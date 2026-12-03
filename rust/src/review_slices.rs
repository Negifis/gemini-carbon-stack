use crate::{cwg_common, rio};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::ops::Range;
use std::path::Path;

const CHUNK_BYTES: usize = 15 * 1024;
const MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;
const CRLF_HEADING: &str = "# Working-tree CRLF files (normalized to LF in Git tree):";

type Owner = Option<String>;
pub(crate) type Ownership = BTreeMap<String, Vec<String>>;

pub(crate) fn ownership(root: &str) -> Ownership {
    let manifest = cwg_common::load_ownership_manifest(root);
    manifest["workers"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, worker)| {
            let paths: Vec<String> = worker["paths"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .filter(|path| !path.trim().is_empty())
                .map(str::to_owned)
                .collect();
            (!paths.is_empty()).then(|| (name.clone(), paths))
        })
        .collect()
}

fn owner_for(path: &str, ownership: &Ownership) -> Owner {
    let mut matched = ownership
        .iter()
        .filter(|(_, paths)| cwg_common::path_matches_any_glob(path, paths));
    let result = matched.next()?;
    matched.next().is_none().then(|| result.0.clone())
}

fn git_patch_paths(
    root: &str,
    old: &str,
    new: &str,
    paths: &[String],
) -> Result<Vec<Vec<String>>, String> {
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--raw",
        "-z",
        old,
        new,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    let (rc, output, _) = rio::run_git_raw(root, &args, 15.0, None, &[]);
    if rc != 0 {
        return Err(format!("git_raw_diff_failed:{rc}"));
    }
    if output.is_empty() {
        return Ok(Vec::new());
    }
    let data = output.strip_suffix(&[0]).ok_or("unfinished_git_raw_diff")?;
    let mut fields = data.split(|b| *b == 0);
    let mut changed_files = Vec::new();
    while let Some(header) = fields.next() {
        if !header.starts_with(b":") {
            return Err("invalid_git_raw_header".to_string());
        }
        let status = header
            .rsplit(|b| *b == b' ')
            .next()
            .and_then(|s| s.first())
            .copied();
        let count = if matches!(status, Some(b'R' | b'C')) {
            2
        } else {
            1
        };
        let mut names = Vec::new();
        for _ in 0..count {
            let path = fields
                .next()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| "missing_git_raw_path".to_string())?;
            names.push(std::str::from_utf8(path).unwrap_or("").to_string());
        }
        changed_files.push(names);
    }
    Ok(changed_files)
}

fn patch_ranges(
    patch: &str,
    file_paths: &[Vec<String>],
    ownership: &Ownership,
) -> (BTreeMap<Owner, Vec<Range<usize>>>, bool) {
    let mut start = 0;
    let mut sections = Vec::new();
    let mut footer = None;
    for line in patch.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            sections.push(start);
        }
        if line.trim_end_matches(['\r', '\n']) == CRLF_HEADING {
            footer = Some(start);
            break;
        }
        start += line.len();
    }
    let aligned = sections.len() == file_paths.len();
    let end = footer.unwrap_or(patch.len());
    let mut grouped: BTreeMap<Owner, Vec<Range<usize>>> = BTreeMap::new();
    let mut assign = |owner: Owner, range: Range<usize>| {
        if !range.is_empty() {
            grouped.entry(owner).or_default().push(range);
        }
    };
    assign(None, 0..sections.first().copied().unwrap_or(end));
    for (i, begin) in sections.iter().copied().enumerate() {
        let owner = aligned
            .then(|| {
                let mut candidates = file_paths[i].iter().map(|path| owner_for(path, ownership));
                let first = candidates.next().flatten();
                if candidates.all(|item| item == first) {
                    first
                } else {
                    None
                }
            })
            .flatten();
        assign(owner, begin..sections.get(i + 1).copied().unwrap_or(end));
    }
    if let Some(mut offset) = footer {
        for line in patch[offset..].split_inclusive('\n') {
            let owner = line
                .strip_prefix("#   ")
                .and_then(|s| s.rsplit_once(" (raw_sha256="))
                .and_then(|(path, _)| owner_for(path, ownership));
            assign(owner, offset..offset + line.len());
            offset += line.len();
        }
    }
    (grouped, aligned)
}

fn chunk_end(text: &str, start: usize, end: usize, free: usize) -> usize {
    if end - start <= free {
        return end;
    }
    let mut cut = start + free;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[start..cut]
        .rfind('\n')
        .map_or(cut, |pos| start + pos + 1)
}

fn write_diff_chunks(
    dir: &Path,
    stem: &str,
    patch: &str,
    ranges: &[Range<usize>],
) -> Result<Vec<Value>, String> {
    let mut chunks = Vec::new();
    let mut data = String::new();
    let mut source = Vec::new();
    let mut flush = |data: &mut String, ranges: &mut Vec<[usize; 2]>| -> Result<(), String> {
        if !data.is_empty() {
            let file = format!("{stem}_{:04}.diff", chunks.len() + 1);
            rio::write_atomic_bytes(&dir.join(&file), data.as_bytes())?;
            chunks.push(json!({"file": file, "bytes": data.len(), "source_ranges": ranges}));
            data.clear();
            ranges.clear();
        }
        Ok(())
    };
    for range in ranges {
        let mut start = range.start;
        while start < range.end {
            let cut = chunk_end(patch, start, range.end, CHUNK_BYTES - data.len());
            if cut == start {
                flush(&mut data, &mut source)?;
                continue;
            }
            data.push_str(&patch[start..cut]);
            source.push([start, cut - start]);
            start = cut;
            if start < range.end {
                flush(&mut data, &mut source)?;
            }
        }
    }
    flush(&mut data, &mut source)?;
    Ok(chunks)
}

fn report_path(value: &Value) -> Option<&str> {
    ["file", "path", "file_path", "absolute_file_path"]
        .iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .or_else(|| {
            ["location", "code_location"].iter().find_map(|key| {
                ["file", "path", "file_path", "absolute_file_path"]
                    .iter()
                    .find_map(|field| value.get(key)?.get(field)?.as_str())
            })
        })
}

fn collect_findings(
    document: &Value,
    source: &str,
    owner: &mut impl FnMut(&str) -> Owner,
    grouped: &mut BTreeMap<Owner, String>,
    record: bool,
) {
    if let Some(rows) = document.as_array() {
        for (i, row) in rows.iter().enumerate() {
            collect_findings(row, &format!("{source}[{i}]"), owner, grouped, true);
        }
    } else if record || report_path(document).is_some() {
        let path = report_path(document).or_else(|| {
            source
                .rsplit('.')
                .next()
                .is_some_and(|field| field.starts_with("files["))
                .then(|| document.as_str())
                .flatten()
        });
        let bucket = grouped.entry(path.and_then(owner)).or_default();
        bucket.push_str(&json!({"source": source, "record": document}).to_string());
        bucket.push('\n');
    } else if let Some(object) = document.as_object() {
        // The verifier emits named sections with row arrays such as files and hits.
        // Scalar section totals stay in the original report.
        for (name, value) in object {
            if value.is_array() || value.is_object() {
                collect_findings(value, &format!("{source}.{name}"), owner, grouped, false);
            }
        }
    }
}

fn read_report(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err("review_report_not_regular_file".into())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        _ => {}
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take((MAX_REPORT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("review_report_exceeds_32_mib".into());
    }
    Ok(Some(bytes))
}

fn findings_by_owner(
    raw: &[u8],
    root: &str,
    ownership: &Ownership,
) -> Result<BTreeMap<Owner, String>, String> {
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let document: Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid_review_report:{e}"))?;
    if !document.is_array() && !document.is_object() {
        return Err("invalid_review_report_root".into());
    }
    let mut cache = HashMap::new();
    let mut owner = |path: &str| {
        cache
            .entry(path.to_owned())
            .or_insert_with(|| match cwg_common::resolve_repo_rel_info(path, root) {
                (Some(rel), true) => owner_for(&rel, ownership),
                _ => None,
            })
            .clone()
    };
    let mut grouped = BTreeMap::new();
    collect_findings(&document, "$", &mut owner, &mut grouped, false);
    Ok(grouped)
}

fn write_finding_chunks(dir: &Path, stem: &str, text: &str) -> Result<Vec<Value>, String> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        // Indent each line to render the original JSON records as data in Markdown.
        let mut data = String::new();
        while start < text.len() && data.len() + 5 < CHUNK_BYTES {
            let line_end = text[start..]
                .find('\n')
                .map_or(text.len(), |pos| start + pos + 1);
            let cut = chunk_end(text, start, line_end, CHUNK_BYTES - data.len() - 5);
            if cut == start {
                break;
            }
            data.push_str("    ");
            data.push_str(&text[start..cut]);
            if cut < line_end || !data.ends_with('\n') {
                data.push('\n');
            }
            start = cut;
        }
        let file = format!("{stem}_findings_{:04}.md", chunks.len() + 1);
        rio::write_atomic_bytes(&dir.join(&file), data.as_bytes())?;
        chunks.push(json!({"file": file, "bytes": data.len()}));
    }
    Ok(chunks)
}

fn cached_index(index: &Path) -> Option<Value> {
    let cached = rio::read_json(index)?;
    let exact = rio::normalize_path(&index.to_string_lossy());
    if cached["index"].as_str()? != exact || !cached["diff_paths_verified"].as_bool()? {
        return None;
    }
    let dir = Path::new(&exact).parent()?;
    let owner_indices = cached["owners"]
        .as_object()?
        .values()
        .chain((!cached["unowned"].is_null()).then(|| &cached["unowned"]));
    for path in owner_indices {
        let path = Path::new(path.as_str()?);
        if path.parent()? != dir || !fs::symlink_metadata(path).ok()?.file_type().is_file() {
            return None;
        }
        let owner = rio::read_json(path)?;
        for item in owner["diff"]
            .as_array()?
            .iter()
            .chain(owner["findings"].as_array()?)
        {
            let file = Path::new(item["file"].as_str()?);
            if file.file_name()? != file.as_os_str() {
                return None;
            }
            let metadata = fs::symlink_metadata(dir.join(file)).ok()?;
            if !metadata.file_type().is_file() || metadata.len() != item["bytes"].as_u64()? {
                return None;
            }
        }
    }
    Some(cached)
}

fn publish(
    dir: &Path,
    patch: &str,
    mut diff: BTreeMap<Owner, Vec<Range<usize>>>,
    mut findings: BTreeMap<Owner, String>,
    ownership: &Ownership,
    diff_paths_verified: bool,
    findings_error: Option<String>,
) -> Result<Value, String> {
    let index = dir.join("index.json");
    let mut owners = Map::new();
    let mut unowned = Value::Null;
    for owner in ownership
        .keys()
        .cloned()
        .map(Some)
        .chain(std::iter::once(None))
    {
        let ranges = diff.remove(&owner).unwrap_or_default();
        let records = findings.remove(&owner).unwrap_or_default();
        if ranges.is_empty() && records.is_empty() {
            continue;
        }
        let stem = match &owner {
            Some(name) => {
                let safe: String = rio::safe_key(name, "worker").chars().take(36).collect();
                let hash = rio::sha256_hex(name.as_bytes());
                format!("review_slice_{safe}_{}", &hash[..12])
            }
            None => "review_slice_unowned".to_owned(),
        };
        let file = dir.join(format!("{stem}.json"));
        let diff = write_diff_chunks(dir, &stem, patch, &ranges)?;
        let findings = write_finding_chunks(dir, &stem, &records)?;
        rio::write_json(
            &file,
            &json!({"owner": owner, "diff": diff, "findings": findings}),
        )?;
        let path = json!(rio::normalize_path(&file.to_string_lossy()));
        if let Some(name) = owner {
            owners.insert(name, path);
        } else {
            unowned = path;
        }
    }
    let result = json!({
        "index": rio::normalize_path(&index.to_string_lossy()),
        "owners": owners, "unowned": unowned, "diff_paths_verified": diff_paths_verified,
        "findings_error": findings_error,
    });
    rio::write_json(&index, &result)?;
    Ok(result)
}

pub(crate) struct ReviewInput<'a> {
    pub root: &'a str,
    pub head: &'a str,
    pub tree: &'a str,
    pub paths: &'a [String],
    pub diff: &'a Path,
    pub scratch: &'a Path,
    pub ownership: &'a Ownership,
}

pub(crate) fn prepare(input: ReviewInput<'_>) -> Result<Option<Value>, String> {
    let ownership = input.ownership;
    if ownership.is_empty() {
        return Ok(None);
    }
    let diff = fs::read_to_string(input.diff).map_err(|e| e.to_string())?;
    let report_name = "verifier_blindspot_results.json";
    let report =
        read_report(&input.diff.with_file_name(report_name)).and_then(|report| match report {
            Some(bytes) => Ok(Some(bytes)),
            None => read_report(&input.scratch.join(report_name)),
        });
    let report_hash = report
        .as_ref()
        .map(|value| value.as_ref().map(|bytes| rio::sha256_hex(bytes)))
        .map_err(String::as_str);
    let identity = json!({
        "version": 1, "ownership": ownership,
        "diff_hash": rio::sha256_hex(diff.as_bytes()), "report_hash": report_hash,
    });
    let digest = rio::sha256_hex(identity.to_string().as_bytes());
    let dir = input
        .diff
        .with_extension("")
        .join(format!("slices_{}", &digest[..16]));
    let index = dir.join("index.json");
    if let Some(cached) = cached_index(&index) {
        return Ok(Some(cached));
    }
    let paths = git_patch_paths(input.root, input.head, input.tree, input.paths);
    let (ranges, verified) = patch_ranges(&diff, paths.as_deref().unwrap_or_default(), ownership);
    let findings = report.and_then(|report| match report {
        Some(raw) => findings_by_owner(&raw, input.root, ownership),
        None => Ok(BTreeMap::new()),
    });
    let (findings, findings_error) = match findings {
        Ok(found) => (found, None),
        Err(error) => (BTreeMap::new(), Some(error)),
    };
    publish(
        &dir,
        &diff,
        ranges,
        findings,
        ownership,
        verified && paths.is_ok(),
        findings_error,
    )
    .map(Some)
}

pub(crate) fn slice_findings(root: &str, input: &Path, output: &Path) -> Result<Value, String> {
    let ownership = ownership(root);
    let bytes = read_report(input)?.ok_or_else(|| "review_report_not_found".to_string())?;
    let findings = findings_by_owner(&bytes, root, &ownership)?;
    let material = json!({"ownership": ownership, "report_hash": rio::sha256_hex(&bytes)});
    let tag = rio::sha256_hex(material.to_string().as_bytes());
    let dir = output.join(format!("findings_{}", &tag[..16]));
    publish(&dir, "", BTreeMap::new(), findings, &ownership, true, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_owner_rename_stays_unowned_and_crlf_notes_are_scoped() {
        let ownership = BTreeMap::from([
            ("api".to_owned(), vec!["api/**".to_owned()]),
            ("ui".to_owned(), vec!["ui/**".to_owned()]),
        ]);
        let rename = "diff --git a/api/x.txt b/ui/x.txt\nsimilarity index 100%\nrename from api/x.txt\nrename to ui/x.txt\n";
        let binary = "diff --git a/ui/screen.png b/ui/screen.png\nBinary files a/ui/screen.png and b/ui/screen.png differ\n";
        let note = "#   ui/text.txt (raw_sha256=123)\n";
        let source = format!("{rename}{binary}{CRLF_HEADING}\n{note}");
        let files = vec![
            vec!["api/x.txt".to_owned(), "ui/x.txt".to_owned()],
            vec!["ui/screen.png".to_owned()],
        ];
        let (ranges, verified) = patch_ranges(&source, &files, &ownership);
        assert!(verified);
        let selected = |owner: Owner| {
            ranges[&owner]
                .iter()
                .map(|r| &source[r.clone()])
                .collect::<String>()
        };
        assert_eq!(selected(None), format!("{rename}{CRLF_HEADING}\n"));
        assert_eq!(selected(Some("ui".to_owned())), format!("{binary}{note}"));
        assert!(!ranges.contains_key(&Some("api".to_owned())));

        let (fallback, verified) = patch_ranges(
            &source[..rename.len() + binary.len()],
            &files[..1],
            &ownership,
        );
        assert!(!verified);
        assert_eq!(
            fallback[&None],
            vec![0..rename.len(), rename.len()..rename.len() + binary.len()]
        );
    }
}
