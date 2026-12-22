use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::rio;
use crate::win32_sqlite;

const SNAPSHOT_PROBE_TIMEOUT: f64 = 60.0;
const WORKTREE_REMOVE_TIMEOUT_SECS: f64 = 300.0;
static CONFLICT_IDX_SEQ: AtomicU64 = AtomicU64::new(1);
static SUBMOD_BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);

fn sanitize_ref_component(raw: &str, fallback: &str, max_chars: usize) -> String {
    let safe = rio::safe_key(raw, fallback);
    let mut cut = truncate_chars(&safe, max_chars).to_string();
    while cut.contains("..") {
        cut = cut.replace("..", "_");
    }
    let trimmed = cut.trim_matches(['.', '-', '_']);
    let no_lock = trimmed
        .strip_suffix(".lock")
        .unwrap_or(trimmed)
        .trim_matches(['.', '-', '_']);
    if no_lock.is_empty() {
        fallback.to_string()
    } else {
        no_lock.to_string()
    }
}

fn make_unique_snap_id(wt_path: &Path) -> String {
    let lbl = wt_path.file_name().and_then(|s| s.to_str()).unwrap_or("wt");
    let short_lbl = sanitize_ref_component(lbl, "wt", 20);
    let seq = SUBMOD_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "{}-{}-{}-{}",
        short_lbl,
        win32_sqlite::now_sec() as i64,
        std::process::id(),
        seq
    )
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn eprintln_line(msg: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(msg.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn abs_clean_path(raw: &str) -> PathBuf {
    if raw.trim().is_empty() {
        rio::resolve_abs_path(Path::new("."))
    } else {
        rio::resolve_abs_path(Path::new(raw))
    }
}

pub fn is_directory_link(path: &Path) -> bool {
    win32_sqlite::is_link_or_junction(path)
}

pub fn unlink_directory_links(root_dir: &str) -> (Vec<String>, Vec<String>) {
    // SAFETY: Detach symlinks and NTFS junctions without recursing into target directories so `git worktree remove` never wipes shared targets like `node_modules`.
    let mut unlinked: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    if root_dir.trim().is_empty() || !Path::new(root_dir).is_dir() {
        return (unlinked, errors);
    }

    let mut stack: Vec<PathBuf> = vec![abs_clean_path(root_dir)];
    while let Some(current) = stack.pop() {
        let entries = match fs::read_dir(rio::win32_fs_path(&current).as_ref()) {
            Ok(rd) => rd,
            Err(exc) => {
                errors.push(format!("scandir:{}:{}", current.to_string_lossy(), exc));
                continue;
            }
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let ft_opt = entry.file_type().ok();
            if ft_opt.is_some_and(|ft| ft.is_file() && !ft.is_symlink()) {
                continue;
            }
            if entry.file_name() == ".git" {
                continue;
            }
            let full = entry.path();
            let fs_full = rio::win32_fs_path(&full);
            let full_ref = fs_full.as_ref();
            let is_link = {
                #[cfg(windows)]
                {
                    entry
                        .metadata()
                        .ok()
                        .map(|m| win32_sqlite::is_meta_link_or_reparse(&m))
                        .unwrap_or_else(|| is_directory_link(full_ref))
                }
                #[cfg(not(windows))]
                {
                    ft_opt
                        .map(|ft| ft.is_symlink())
                        .unwrap_or_else(|| is_directory_link(full_ref))
                }
            };
            if is_link {
                let unlink_res = if cfg!(windows) {
                    win32_sqlite::remove_junction_dir(full_ref).or_else(|e1| {
                        let is_file_symlink = fs::symlink_metadata(full_ref)
                            .map(|m| m.file_type().is_symlink() && !m.is_dir())
                            .unwrap_or(false);
                        if is_file_symlink {
                            fs::remove_file(full_ref).map_err(|e2| format!("{}; {}", e1, e2))
                        } else {
                            Err(e1)
                        }
                    })
                } else {
                    fs::remove_file(full_ref)
                        .map_err(|e| e.to_string())
                        .or_else(|_| win32_sqlite::remove_junction_dir(full_ref))
                };
                match unlink_res {
                    Ok(()) => unlinked.push(rio::normalize_path(&full.to_string_lossy())),
                    Err(exc) => errors.push(format!("unlink:{}:{}", full.to_string_lossy(), exc)),
                }
            } else if ft_opt.is_some_and(|ft| ft.is_dir()) {
                stack.push(full);
            }
        }
    }

    (unlinked, errors)
}

fn git_out(p: &str, a: &[&str]) -> Result<String, String> {
    let (rc, o, e) = rio::run_git(p, a, SNAPSHOT_PROBE_TIMEOUT);
    if rc == 0 { Ok(o) } else { Err(if e.trim().is_empty() { format!("exit_{}", rc) } else { e.trim().into() }) }
}
fn pending_files(p: &str) -> Result<Vec<String>, String> { Ok(git_out(p, &["status", "--porcelain=v1", "--untracked-files=normal"])?.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect()) }
fn commit_tree_obj(top: &str, tree: &str, parents: &[&str], msg: &str) -> Result<String, String> {
    let mut args: Vec<&str> = vec!["commit-tree", tree];
    for p in parents {
        if !p.trim().is_empty() {
            args.push("-p");
            args.push(p);
        }
    }
    args.push("-m");
    args.push(msg);
    let (rc, out, err) = rio::run_git(top, &args, 15.0);
    let oid = out.trim().to_string();
    if rc != 0 || oid.is_empty() {
        Err(if err.trim().is_empty() {
            "git commit-tree failed".into()
        } else {
            truncate_chars(err.trim(), 160).to_string()
        })
    } else {
        Ok(oid)
    }
}

fn run_git_with_prefix_raw(
    cwd: &str,
    prefix: &[&str],
    sub_args: &[&str],
    timeout_secs: f64,
    stdin_bytes: Option<&[u8]>,
    extra_env: &[(&str, &str)],
) -> (i32, Vec<u8>, String) {
    let mut args = Vec::with_capacity(prefix.len() + sub_args.len());
    args.extend_from_slice(prefix);
    args.extend_from_slice(sub_args);
    rio::run_git_raw(cwd, &args, timeout_secs, stdin_bytes, extra_env)
}

fn capture_conflicted_index_trees_for_index(
    git_cwd: &str,
    git_prefix: &[&str],
    src_idx: &Path,
    extra_env: &[(&str, &str)],
) -> Result<(String, String), String> {
    // SAFETY: Build `staged_tree` (verbatim stage-0 staged files) and `conflicts_tree` (pure `stage<N>/<path>` entries) in TWO separate temp index files so synthetic stage prefixes can never overwrite or collide with staged user paths.
    if inspect_plain_path(src_idx).ok() != Some(PlainPathKind::File) {
        return Err("conflicted index snapshot failed: real git index file missing".into());
    }
    let dir = env::temp_dir().join(format!(
        "cwg-cidx-{}-{}",
        std::process::id(),
        CONFLICT_IDX_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("temp index dir failed: {}", e))?;
    let _guard = TempDirGuard(dir.clone());
    let tmp_idx_staged = dir.join("index-staged");
    fs::copy(rio::win32_fs_path(src_idx).as_ref(), &tmp_idx_staged)
        .map_err(|e| format!("copy git index failed: {}", e))?;
    let tmp_idx_staged_s = tmp_idx_staged.to_string_lossy().into_owned();
    let mut ge_staged: Vec<(&str, &str)> = Vec::with_capacity(2 + extra_env.len());
    ge_staged.extend_from_slice(extra_env);
    ge_staged.push(("GIT_INDEX_FILE", tmp_idx_staged_s.as_str()));
    ge_staged.push(("LC_ALL", "C"));

    let (rc_u, out_u, err_u) = run_git_with_prefix_raw(
        git_cwd,
        git_prefix,
        &["ls-files", "-u", "-z"],
        10.0,
        None,
        &ge_staged,
    );
    if rc_u != 0 || out_u.is_empty() {
        return Err(format!("ls-files -u -z failed: {}", truncate_chars(err_u.trim(), 120)));
    }
    let mut unmerged_paths = BTreeSet::<Vec<u8>>::new();
    let mut conflict_info_buf = Vec::<u8>::new();
    for rec in out_u.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            return Err("malformed ls-files -u record".into());
        };
        let meta = std::str::from_utf8(&rec[..tab])
            .map_err(|_| "non-ascii metadata in unmerged index".to_string())?;
        let mut parts = meta.split_whitespace();
        let (Some(mode), Some(oid), Some(stage)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("malformed ls-files -u metadata".into());
        };
        let path_bytes = &rec[tab + 1..];
        unmerged_paths.insert(path_bytes.to_vec());
        conflict_info_buf.extend_from_slice(format!("{} {} 0\tstage{}/", mode, oid, stage).as_bytes());
        conflict_info_buf.extend_from_slice(path_bytes);
        conflict_info_buf.push(0);
    }
    let mut rm_buf = Vec::<u8>::new();
    for p in &unmerged_paths {
        rm_buf.extend_from_slice(p);
        rm_buf.push(0);
    }
    let (rc_rm, _, err_rm) = run_git_with_prefix_raw(
        git_cwd,
        git_prefix,
        &["update-index", "-z", "--force-remove", "--stdin"],
        30.0,
        Some(&rm_buf),
        &ge_staged,
    );
    if rc_rm != 0 {
        return Err(format!("update-index remove unmerged failed: {}", truncate_chars(err_rm.trim(), 120)));
    }
    let (rc_wt_st, out_wt_st, err_wt_st) = run_git_with_prefix_raw(
        git_cwd,
        git_prefix,
        &["write-tree"],
        30.0,
        None,
        &ge_staged,
    );
    let staged_tree = String::from_utf8_lossy(&out_wt_st).trim().to_string();
    if rc_wt_st != 0 || staged_tree.is_empty() {
        return Err(format!("staged write-tree failed: {}", truncate_chars(err_wt_st.trim(), 120)));
    }

    let tmp_idx_conflicts = dir.join("index-conflicts");
    let tmp_idx_conflicts_s = tmp_idx_conflicts.to_string_lossy().into_owned();
    let mut ge_conflicts: Vec<(&str, &str)> = Vec::with_capacity(2 + extra_env.len());
    ge_conflicts.extend_from_slice(extra_env);
    ge_conflicts.push(("GIT_INDEX_FILE", tmp_idx_conflicts_s.as_str()));
    ge_conflicts.push(("LC_ALL", "C"));
    let (rc_up, _, err_up) = run_git_with_prefix_raw(
        git_cwd,
        git_prefix,
        &["update-index", "-z", "--index-info"],
        30.0,
        Some(&conflict_info_buf),
        &ge_conflicts,
    );
    if rc_up != 0 {
        return Err(format!("update-index preserve conflict stages failed: {}", truncate_chars(err_up.trim(), 120)));
    }
    let (rc_wt_cf, out_wt_cf, err_wt_cf) = run_git_with_prefix_raw(
        git_cwd,
        git_prefix,
        &["write-tree"],
        30.0,
        None,
        &ge_conflicts,
    );
    let conflicts_tree = String::from_utf8_lossy(&out_wt_cf).trim().to_string();
    if rc_wt_cf != 0 || conflicts_tree.is_empty() {
        return Err(format!("conflicts write-tree failed: {}", truncate_chars(err_wt_cf.trim(), 120)));
    }
    Ok((staged_tree, conflicts_tree))
}

fn capture_conflicted_index_trees(top: &str) -> Result<(String, String), String> {
    let (rc_ip, raw_ip, err_ip) = rio::run_git(top, &["rev-parse", "--git-path", "index"], 5.0);
    let ip_rel = raw_ip.trim();
    if rc_ip != 0 || ip_rel.is_empty() {
        return Err(format!("rev-parse --git-path index failed: {}", truncate_chars(err_ip.trim(), 120)));
    }
    let ip_p = Path::new(ip_rel);
    let src_idx = if ip_p.is_absolute() { ip_p.to_path_buf() } else { Path::new(top).join(ip_p) };
    capture_conflicted_index_trees_for_index(top, &[], &src_idx, &[])
}

fn capture_snapshot_commits(
    top: &str,
    head: Option<&str>,
    msg: &str,
) -> Result<(String, Option<String>, Option<String>), String> {
    // SAFETY: Capture staged index (and conflict stages in a disjoint tree when unmerged) BEFORE working-tree snapshot via isolated/read-only `git write-tree` so neither staged changes nor conflict stages can overwrite each other or be lost to `git add -A`.
    let head_parents: Vec<&str> = head.iter().copied().collect();
    let (rc_u, out_u, err_u) = rio::run_git(top, &["ls-files", "-u"], 10.0);
    if rc_u != 0 {
        return Err(format!("git ls-files failed: {}", truncate_chars(err_u.trim(), 120)));
    }
    let mut idx_tree = String::new();
    let mut idx_commit: Option<String> = None;
    let mut conflicts_commit: Option<String> = None;
    if out_u.trim().is_empty() {
        let (rc_wt, out_wt, err_wt) = rio::run_git(top, &["write-tree"], 30.0);
        if rc_wt == 0 {
            let candidate_idx_tree = out_wt.trim().to_string();
            let staged_differs = if let Some(h) = head {
                let ht_ref = format!("{}^{{tree}}", h);
                let (rc_ht, out_ht, _) = rio::run_git(top, &["rev-parse", "--verify", "-q", &ht_ref], 5.0);
                rc_ht == 0 && !candidate_idx_tree.is_empty() && candidate_idx_tree != out_ht.trim()
            } else {
                let (rc_ls, out_ls, _) = rio::run_git(top, &["ls-files", "--cached", "-z"], 10.0);
                rc_ls == 0 && !out_ls.is_empty() && !candidate_idx_tree.is_empty()
            };
            if staged_differs {
                idx_tree = candidate_idx_tree;
                let idx_msg = format!("staged index before {}", msg);
                idx_commit = Some(commit_tree_obj(top, &idx_tree, &head_parents, &idx_msg)?);
            }
        } else {
            return Err(format!(
                "git write-tree failed: {}",
                truncate_chars(err_wt.trim(), 120)
            ));
        }
    } else {
        let (staged_tree, conflicts_tree) = capture_conflicted_index_trees(top)?;
        idx_tree = staged_tree;
        let idx_msg = format!("staged index before {}", msg);
        let cf_msg = format!("conflict stages before {}", msg);
        idx_commit = Some(commit_tree_obj(top, &idx_tree, &head_parents, &idx_msg)?);
        conflicts_commit = Some(commit_tree_obj(top, &conflicts_tree, &head_parents, &cf_msg)?);
    }

    let wt_tree = rio::capture_worktree_tree_oid(top, SNAPSHOT_PROBE_TIMEOUT);
    if wt_tree.is_empty() {
        return Err("capture_worktree_tree_oid_failed".into());
    }
    if let (Some(ref sc), Some(ref cc)) = (&idx_commit, &conflicts_commit) {
        // SAFETY: Always create `wt_commit` with both `sc` and `cc` as parents so BOTH disjoint snapshots stay reachable from the snapshot branch/ref even if `wt_tree == idx_tree`.
        let wt_commit = commit_tree_obj(top, &wt_tree, &[sc.as_str(), cc.as_str()], msg)?;
        return Ok((wt_commit, idx_commit, conflicts_commit));
    }
    if let Some(ref ic) = idx_commit {
        if wt_tree == idx_tree {
            return Ok((ic.clone(), idx_commit, None));
        }
        let wt_commit = commit_tree_obj(top, &wt_tree, &[ic.as_str()], msg)?;
        return Ok((wt_commit, idx_commit, None));
    }
    let wt_commit = commit_tree_obj(top, &wt_tree, &head_parents, msg)?;
    Ok((wt_commit, None, None))
}

pub fn snapshot_for_removal(p: &str, name: Option<&str>, br: Option<&str>) -> Option<Value> {
    if p.trim().is_empty() || !Path::new(p).is_dir() || git_out(p, &["rev-parse", "--git-dir"]).is_err() { return None; }
    let err = |m: String| Some(json!({"error": m}));
    let Ok(pend) = pending_files(p) else { return err("git status did not answer, so a clean tree cannot be told from a busy one".into()); };
    let ne = |r: Result<String, String>| r.ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let cur = ne(git_out(p, &["rev-parse", "--abbrev-ref", "HEAD"])).filter(|s| s != "HEAD").or_else(|| br.map(str::trim).filter(|b| !b.is_empty()).map(str::to_string));
    let pcnt = |s: &str| { let t = s.trim(); (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.parse::<usize>().ok()).flatten() };
    let ahead_res = git_out(p, &["rev-list", "--count", "@{upstream}..HEAD"]).and_then(|u| pcnt(&u).ok_or(u)).or_else(|_| {
        git_out(p, &["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes"]).and_then(|refs| {
            let own = cur.as_deref().map(str::trim).filter(|b| !b.is_empty()).map(|b| format!("refs/heads/{}", b));
            let mut a = vec!["rev-list", "--count", "HEAD", "--not"];
            a.extend(refs.lines().map(str::trim).filter(|r| !r.is_empty() && own.as_deref() != Some(*r)));
            git_out(p, &a).and_then(|o| pcnt(&o).ok_or(o))
        })
    });
    let ahead = match ahead_res { Ok(n) => n, Err(_) if pend.is_empty() => return err("git could not say whether this branch holds commits nothing else reaches".into()), Err(_) => 0 };
    if pend.is_empty() && ahead == 0 { return None; }
    let stamp = win32_sqlite::format_iso_utc(win32_sqlite::now_sec()).get(..10).map_or_else(|| "19700101".into(), |s| s.replace('-', ""));
    let bn = name.map(str::trim).filter(|s| !s.is_empty()).or_else(|| Path::new(p.trim_end_matches(['/', '\\'])).file_name().and_then(|s| s.to_str())).unwrap_or("worktree");
    let lr: String = bn.chars().map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' }).collect();
    let lbl = truncate_chars(&lr, 60);
    let base = format!("wip/{}-{}", lbl, stamp);
    let Some(target) = (0..50).filter(|&i| i != 1).map(|i| if i == 0 { base.clone() } else { format!("{}-{}", base, i) }).find(|c| rio::run_git(p, &["rev-parse", "--verify", "--quiet", c], 5.0).0 != 0) else { return err(format!("no free wip/ branch name for {}", lbl)); };
    let head = ne(git_out(p, &["rev-parse", "HEAD"]));
    if head.is_none() && pend.is_empty() { return None; }
    let (mode, files, commit, staged_commit, conflicts_commit) = if pend.is_empty() {
        ("ref", 0, head.unwrap_or_default(), None, None)
    } else {
        let msg = format!("snapshot: unfinished work from worktree {}", lbl);
        let (wt_c, st_c, cf_c) = match capture_snapshot_commits(p, head.as_deref(), &msg) {
            Ok(triple) => triple,
            Err(m) => return err(m),
        };
        ("commit", pend.len(), wt_c, st_c, cf_c)
    };
    if rio::run_git(p, &["branch", &target, &commit], 10.0).0 != 0 { return err(format!("could not create branch {}", target)); }
    let mut out = json!({"branch": target, "mode": mode, "files": files, "ahead": ahead, "head": commit});
    if let Some(sc) = staged_commit {
        out["staged_commit"] = Value::String(sc);
    }
    if let Some(cc) = conflicts_commit {
        out["conflicts_commit"] = Value::String(cc);
    }
    Some(out)
}

pub fn snapshot_dirty_worktree(worktree_dir: &str, label: &str) -> Value {
    let wt = abs_clean_path(worktree_dir);
    let wt_str = wt.to_string_lossy().into_owned();
    let Some(top) = rio::git_toplevel(&wt_str, false) else {
        return json!({"ok": false, "error": "not_a_git_worktree"});
    };

    let (rc_st, status_out, _) = rio::run_git(&top, &["status", "--porcelain=v1"], 5.0);
    if rc_st != 0 {
        return json!({"ok": false, "error": "git_status_failed"});
    }
    if status_out.trim().is_empty() {
        return json!({"ok": true, "clean": true, "ref": "", "commit": ""});
    }

    let parent_sha = rio::git_head_oid(&top);
    let head_opt = (!parent_sha.is_empty()).then_some(parent_sha.as_str());
    let now = win32_sqlite::now_sec();
    let commit_msg = format!(
        "WIP snapshot ({}) at {}",
        label,
        win32_sqlite::format_iso_utc(now)
    );
    let (commit_sha, staged_commit, conflicts_commit) = match capture_snapshot_commits(&top, head_opt, &commit_msg) {
        Ok(triple) => triple,
        Err(err_s) => {
            return json!({
                "ok": false,
                "error": format!("git_commit_tree_failed:{}", truncate_chars(&err_s, 160)),
            });
        }
    };

    let clean_lbl = sanitize_ref_component(label, "wip", 20);
    let mut ref_name = String::new();
    let mut created = false;
    let mut err4 = String::new();
    for attempt in 0..16u64 {
        let cand = if attempt == 0 {
            format!("refs/wip/{}-{}", clean_lbl, now as i64)
        } else {
            let seq = SUBMOD_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
            format!(
                "refs/wip/{}-{}-{}-{}",
                clean_lbl,
                now as i64,
                std::process::id(),
                seq
            )
        };
        if rio::run_git(&top, &["rev-parse", "--verify", "-q", &cand], 5.0).0 == 0 {
            continue;
        }
        let payload = format!("create {} {}\n", cand, commit_sha);
        let (rc4, _, e4) = rio::run_git_raw(
            &top,
            &["update-ref", "--stdin"],
            5.0,
            Some(payload.as_bytes()),
            &[("LC_ALL", "C")],
        );
        if rc4 == 0 {
            ref_name = cand;
            created = true;
            break;
        }
        if rio::run_git(&top, &["rev-parse", "--verify", "-q", &cand], 5.0).0 == 0 {
            continue;
        }
        err4 = e4;
        break;
    }
    if !created {
        return json!({
            "ok": false,
            "error": format!("git_update_ref_failed:{}", truncate_chars(err4.trim(), 160)),
        });
    }

    let mut out = json!({
        "ok": true,
        "clean": false,
        "ref": ref_name,
        "commit": commit_sha,
        "worktree": rio::normalize_path(&top),
    });
    if let Some(sc) = staged_commit {
        out["staged_commit"] = Value::String(sc);
    }
    if let Some(cc) = conflicts_commit {
        out["conflicts_commit"] = Value::String(cc);
    }
    out
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    let norm_a = rio::fold_path(&a.to_string_lossy());
    let norm_b = rio::fold_path(&b.to_string_lossy());
    if !norm_a.is_empty() && norm_a == norm_b {
        return true;
    }
    matches!(
        (
            fs::canonicalize(rio::win32_fs_path(a).as_ref()),
            fs::canonicalize(rio::win32_fs_path(b).as_ref())
        ),
        (Ok(ca), Ok(cb)) if ca == cb
    )
}

fn fold_boundary_contains(child_str: &str, anc_str: &str) -> bool {
    let ch = rio::fold_path(child_str);
    let anc = rio::fold_path(anc_str);
    if anc.is_empty() || ch.is_empty() {
        return false;
    }
    if ch == anc {
        return true;
    }
    if anc.ends_with('/') {
        ch.starts_with(&anc)
    } else {
        ch.strip_prefix(&anc).is_some_and(|r| r.starts_with('/'))
    }
}

fn path_is_within(child: &Path, ancestor: &Path) -> bool {
    let ch_res = rio::resolve_abs_path(child);
    let anc_res = rio::resolve_abs_path(ancestor);
    if fold_boundary_contains(&ch_res.to_string_lossy(), &anc_res.to_string_lossy()) {
        return true;
    }
    matches!(
        (
            fs::canonicalize(rio::win32_fs_path(child).as_ref()),
            fs::canonicalize(rio::win32_fs_path(ancestor).as_ref())
        ),
        (Ok(ca), Ok(cb)) if fold_boundary_contains(&ca.to_string_lossy(), &cb.to_string_lossy())
    )
}

#[cfg(windows)]
const MAX_SUBMODULE_TREE_DEPTH: usize = 8;

#[cfg(windows)]
const MAX_ADMIN_MODULES_DEPTH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlainPathKind {
    Dir,
    File,
    Other,
    Reparse,
}

fn inspect_plain_path(p: &Path) -> std::io::Result<PlainPathKind> {
    let meta = fs::symlink_metadata(rio::win32_fs_path(p).as_ref())?;
    #[cfg(windows)]
    let is_reparse = win32_sqlite::is_path_link_or_junction(p, &meta);
    #[cfg(not(windows))]
    let is_reparse = meta.file_type().is_symlink();
    if is_reparse {
        Ok(PlainPathKind::Reparse)
    } else if meta.is_dir() {
        Ok(PlainPathKind::Dir)
    } else if meta.is_file() {
        Ok(PlainPathKind::File)
    } else {
        Ok(PlainPathKind::Other)
    }
}

fn plain_file_sha256(p: &Path, err_tag: &str) -> Result<Option<String>, String> {
    match inspect_plain_path(p) {
        Ok(PlainPathKind::File) => {
            let bytes =
                fs::read(rio::win32_fs_path(p).as_ref()).map_err(|_| err_tag.to_string())?;
            Ok(Some(rio::sha256_hex(&bytes)))
        }
        Ok(_) => Err(err_tag.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(err_tag.to_string()),
    }
}

const ORPHAN_ADMIN_PSEUDO_REFS: &[&str] = &[
    "ORIG_HEAD",
    "MERGE_HEAD",
    "MERGE_AUTOSTASH",
    "AUTO_MERGE",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_HEAD",
    "BISECT_EXPECTED_REV",
    "NOTES_MERGE_PARTIAL",
    "NOTES_MERGE_REF",
];

const ORPHAN_ADMIN_IN_PROGRESS_DIRS: &[&str] = &["rebase-merge", "rebase-apply", "sequencer"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AdminStateFingerprint {
    head_sha: Option<String>,
    index_sha: Option<String>,
    logs_head_sha: Option<String>,
    pseudo_shas: Vec<(String, String)>,
    #[serde(default)]
    has_in_progress_op: bool,
    #[serde(default)]
    worktree_refs_sha: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingAdminBreadcrumb {
    worktree_fold: String,
    common_git_dir: String,
    admin_dir: String,
    snapshot_dirty: bool,
    fingerprint: AdminStateFingerprint,
    #[serde(default)]
    adm_deletion_committed: bool,
}

impl PendingAdminBreadcrumb {
    fn matches_fingerprint(&self, cur: &AdminStateFingerprint) -> bool {
        &self.fingerprint == cur
    }
}

#[derive(Clone, Debug)]
struct OrphanWorktreeSnapshotRecord {
    ref_prefix: String,
    head: Option<String>,
    staged_commit: Option<String>,
    conflicts_commit: Option<String>,
    reflog_count: usize,
    pseudo_ref_count: usize,
    wt_ref_count: usize,
}

#[derive(Default)]
struct OrphanAdminCleanupResult {
    orphan_snapshot: Option<OrphanWorktreeSnapshotRecord>,
    #[cfg(windows)]
    submodule_snapshots: Vec<SubmoduleSnapshotRecord>,
}

struct OrphanAdminFound {
    common_dir: PathBuf,
    admin_dir: PathBuf,
    confirmed_pending: Option<PendingAdminBreadcrumb>,
}

enum OrphanAdminLookup {
    Found(Box<OrphanAdminFound>),
    CheckedNone,
    UncheckedNoRepo,
}

fn collect_orphan_admin_pseudo_ref_names(adm: &Path) -> Result<Vec<String>, String> {
    let mut names: BTreeSet<String> = ORPHAN_ADMIN_PSEUDO_REFS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let rd = fs::read_dir(rio::win32_fs_path(adm).as_ref())
        .map_err(|_| "orphan_admin_pseudoref_unreadable".to_string())?;
    for ent_res in rd {
        let ent = ent_res.map_err(|_| "orphan_admin_pseudoref_unreadable".to_string())?;
        if let Some(fname) = ent.file_name().to_str() {
            if (fname.ends_with("_HEAD") || fname.ends_with("_AUTOSTASH"))
                && fname.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            {
                names.insert(fname.to_string());
            }
        }
    }
    Ok(names.into_iter().collect())
}

fn has_orphan_admin_in_progress_op(adm: &Path) -> Result<bool, String> {
    for name in ORPHAN_ADMIN_IN_PROGRESS_DIRS {
        match fs::symlink_metadata(rio::win32_fs_path(&adm.join(name)).as_ref()) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("orphan_admin_in_progress_op_refused".into()),
        }
    }
    Ok(false)
}

fn collect_plain_subtree_files(
    dir: &Path,
    err_tag: &str,
) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    match inspect_plain_path(dir) {
        Ok(PlainPathKind::Dir) => {}
        Ok(_) => return Err(err_tag.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(_) => return Err(err_tag.into()),
    }
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur, prefix)) = stack.pop() {
        let rd = fs::read_dir(rio::win32_fs_path(&cur).as_ref())
            .map_err(|_| err_tag.to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|_| err_tag.to_string())?;
            let fname = ent.file_name();
            let full = cur.join(&fname);
            let fname_s = fname.to_string_lossy();
            let rel = if prefix.is_empty() {
                fname_s.into_owned()
            } else {
                format!("{}/{}", prefix, fname_s)
            };
            match inspect_plain_path(&full) {
                Ok(PlainPathKind::Dir) => stack.push((full, rel)),
                Ok(PlainPathKind::File) => out.push((rel, full)),
                _ => return Err(err_tag.into()),
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn uses_non_files_ref_storage(adm: &Path, common_dir: &Path) -> Result<bool, String> {
    match inspect_plain_path(&adm.join("HEAD")) {
        Ok(PlainPathKind::File) => {}
        _ => return Err("orphan_admin_head_unreadable".into()),
    }
    let head_raw = fs::read_to_string(rio::win32_fs_path(&adm.join("HEAD")).as_ref())
        .map_err(|_| "orphan_admin_head_unreadable".to_string())?;
    let head_line = head_raw.lines().next().map(str::trim).unwrap_or("");
    if head_line.is_empty() {
        return Err("orphan_admin_head_unreadable".into());
    }
    let mut non_files = head_line == "ref: refs/heads/.invalid";
    for dir in [adm.join("reftable"), common_dir.join("reftable")] {
        match inspect_plain_path(&dir) {
            Ok(PlainPathKind::Dir) => non_files = true,
            Ok(_) => return Err("orphan_admin_reftable_unreadable".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("orphan_admin_reftable_unreadable".into()),
        }
    }
    Ok(non_files)
}

fn compute_worktree_refs_tree_sha(adm: &Path) -> Result<Option<String>, String> {
    let mut digests: Vec<String> = Vec::new();
    for (label, subdir, err_tag) in [
        ("refs", adm.join("refs"), "orphan_admin_wtrefs_unreadable"),
        ("logs/refs", adm.join("logs").join("refs"), "orphan_admin_reflog_unreadable"),
        ("reftable", adm.join("reftable"), "orphan_admin_reftable_unreadable"),
    ] {
        for (rel, full) in collect_plain_subtree_files(&subdir, err_tag)? {
            if let Some(sha) = plain_file_sha256(&full, err_tag)? {
                digests.push(format!("{}\0{}\0{}", label, rel, sha));
            }
        }
    }
    if digests.is_empty() {
        Ok(None)
    } else {
        Ok(Some(rio::sha256_hex(digests.join("\n").as_bytes())))
    }
}

fn capture_admin_state_fingerprint(adm: &Path) -> Result<AdminStateFingerprint, String> {
    let head_sha = plain_file_sha256(&adm.join("HEAD"), "orphan_admin_head_unreadable")?;
    let index_sha = plain_file_sha256(&adm.join("index"), "orphan_admin_index_unreadable")?;
    let logs_dir = adm.join("logs");
    let logs_head_sha = match inspect_plain_path(&logs_dir) {
        Ok(PlainPathKind::Dir) => {
            plain_file_sha256(&logs_dir.join("HEAD"), "orphan_admin_reflog_unreadable")?
        }
        Ok(_) => return Err("orphan_admin_reflog_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("orphan_admin_reflog_unreadable".into()),
    };
    let mut pseudo_shas = Vec::new();
    for name in collect_orphan_admin_pseudo_ref_names(adm)? {
        if let Some(sha) =
            plain_file_sha256(&adm.join(&name), "orphan_admin_pseudoref_unreadable")?
        {
            pseudo_shas.push((name, sha));
        }
    }
    let has_in_progress_op = has_orphan_admin_in_progress_op(adm)?;
    let worktree_refs_sha = compute_worktree_refs_tree_sha(adm)?;
    Ok(AdminStateFingerprint {
        head_sha,
        index_sha,
        logs_head_sha,
        pseudo_shas,
        has_in_progress_op,
        worktree_refs_sha,
    })
}

fn pending_admin_breadcrumb_path(wt_path: &Path) -> PathBuf {
    let wt_fold = rio::fold_path(&rio::resolve_abs_path(wt_path).to_string_lossy());
    let key = rio::sha256_hex(wt_fold.as_bytes());
    rio::state_dir()
        .join("worktree-guard")
        .join("pending-admin")
        .join(format!("{}.json", key))
}

fn save_pending_admin_breadcrumb(
    wt_path: &Path,
    admin_dir: &Path,
    common_git_dir: &Path,
    snapshot_dirty: bool,
    fingerprint: &AdminStateFingerprint,
    adm_deletion_committed: bool,
) {
    let rec = PendingAdminBreadcrumb {
        worktree_fold: rio::fold_path(&rio::resolve_abs_path(wt_path).to_string_lossy()),
        common_git_dir: rio::normalize_path(&rio::resolve_abs_path(common_git_dir).to_string_lossy()),
        admin_dir: rio::normalize_path(&rio::resolve_abs_path(admin_dir).to_string_lossy()),
        snapshot_dirty,
        fingerprint: fingerprint.clone(),
        adm_deletion_committed,
    };
    if let Ok(val) = serde_json::to_value(&rec) {
        let _ = rio::write_json(&pending_admin_breadcrumb_path(wt_path), &val);
    }
}

fn mark_pending_admin_deletion_committed(wt_path: &Path, admin_dir: &Path) {
    if let Some(mut b) = load_pending_admin_breadcrumb(wt_path) {
        if same_dir_path(Path::new(&b.admin_dir), admin_dir) && !b.adm_deletion_committed {
            b.adm_deletion_committed = true;
            if let Ok(val) = serde_json::to_value(&b) {
                let _ = rio::write_json(&pending_admin_breadcrumb_path(wt_path), &val);
            }
        }
    }
}

fn verify_only_empty_plain_subdirs(root: &Path) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if inspect_plain_path(&dir).ok() != Some(PlainPathKind::Dir) {
            return Err("orphan_partial_admin_unexpected_entry".into());
        }
        let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref())
            .map_err(|_| "orphan_partial_admin_unexpected_entry".to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|_| "orphan_partial_admin_unexpected_entry".to_string())?;
            let child = dir.join(ent.file_name());
            match inspect_plain_path(&child) {
                Ok(PlainPathKind::Dir) => stack.push(child),
                _ => return Err("orphan_partial_admin_unexpected_entry".into()),
            }
        }
    }
    Ok(())
}

fn load_pending_admin_breadcrumb(wt_path: &Path) -> Option<PendingAdminBreadcrumb> {
    let wt_fold = rio::fold_path(&rio::resolve_abs_path(wt_path).to_string_lossy());
    let val = rio::read_json(&pending_admin_breadcrumb_path(wt_path))?;
    let rec: PendingAdminBreadcrumb = serde_json::from_value(val).ok()?;
    (rec.worktree_fold == wt_fold).then_some(rec)
}

fn remove_pending_admin_breadcrumb(wt_path: &Path) {
    let _ = fs::remove_file(pending_admin_breadcrumb_path(wt_path));
}

struct PendingBreadcrumbGuard<'a> {
    wt_path: &'a Path,
    admin_dir: Option<&'a Path>,
}

impl Drop for PendingBreadcrumbGuard<'_> {
    fn drop(&mut self) {
        let adm_still_exists = self.admin_dir.is_some_and(|a| a.exists());
        if self.wt_path.exists() || !adm_still_exists {
            remove_pending_admin_breadcrumb(self.wt_path);
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum AdminModulesEntry {
    Missing,
    Dir,
    File,
    Other,
}

#[cfg(windows)]
fn admin_modules_entry_kind(p: &Path) -> Result<AdminModulesEntry, String> {
    match inspect_plain_path(p) {
        Ok(PlainPathKind::Reparse) => Err("admin_modules_reparse".into()),
        Ok(PlainPathKind::Dir) => Ok(AdminModulesEntry::Dir),
        Ok(PlainPathKind::File) => Ok(AdminModulesEntry::File),
        Ok(PlainPathKind::Other) => Ok(AdminModulesEntry::Other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AdminModulesEntry::Missing),
        Err(_) => Err("admin_modules_unreadable".into()),
    }
}

fn resolve_path_against(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw.trim());
    if p.is_absolute() {
        rio::resolve_abs_path(p)
    } else {
        rio::resolve_abs_path(&base.join(p))
    }
}

fn run_git_longpaths_probe(cwd: &str, extra: &[&str]) -> (i32, String, String) {
    let mut args = Vec::with_capacity(2 + extra.len());
    args.push("-c");
    args.push("core.longpaths=true");
    args.extend_from_slice(extra);
    rio::run_git_env(cwd, &args, SNAPSHOT_PROBE_TIMEOUT, &[("LC_ALL", "C")])
}

#[cfg(windows)]
fn resolve_submodule_git_dirs(sub_path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let sub_s = sub_path.to_string_lossy().into_owned();
    let (rc, out, _) = run_git_longpaths_probe(
        &sub_s,
        &["rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"],
    );
    if rc != 0 {
        return Err("submodule_gitdir_unreadable".into());
    }
    let lines: Vec<&str> = out.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.len() != 3 || lines.iter().any(|l| l.trim().is_empty()) {
        return Err("submodule_gitdir_unreadable".into());
    }
    let top_path = rio::resolve_abs_path(Path::new(lines[0].trim()));
    if !same_dir_path(&top_path, sub_path) {
        return Err("submodule_toplevel_mismatch".into());
    }
    Ok((
        resolve_path_against(sub_path, lines[1]),
        resolve_path_against(sub_path, lines[2]),
    ))
}

#[cfg(windows)]
#[derive(Clone, PartialEq, Eq)]
struct SubmoduleGitdirFingerprint {
    head_oid: String,
    refs: Vec<(String, String)>,
    reflog_oids: Vec<String>,
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct SubmoduleSnapshotRecord {
    gitdir_label: String,
    backup_repo: String,
    ref_prefix: String,
    head: String,
}

#[cfg(windows)]
struct SubmoduleBackupState<'a> {
    wt_path: &'a Path,
    admin_dir: &'a Path,
    common_git_dir: &'a Path,
    snap_id: String,
    preserved_gitdirs: HashMap<String, SubmoduleGitdirFingerprint>,
    snapshots: Vec<SubmoduleSnapshotRecord>,
}

fn resolve_worktree_common_git_dir(admin_dir: &Path, wt_path: &Path) -> Result<PathBuf, String> {
    let commondir_file = admin_dir.join("commondir");
    if inspect_plain_path(&commondir_file).ok() != Some(PlainPathKind::File) {
        return Err("admin_commondir_missing".into());
    }
    let raw = fs::read_to_string(rio::win32_fs_path(&commondir_file).as_ref())
        .map_err(|_| "admin_commondir_unreadable".to_string())?;
    let line = raw.lines().next().map(str::trim).unwrap_or("");
    if line.is_empty() {
        return Err("admin_commondir_empty".into());
    }
    let common_dir = resolve_path_against(admin_dir, line);
    if inspect_plain_path(&common_dir).ok() != Some(PlainPathKind::Dir) {
        return Err("admin_commondir_not_dir".into());
    }
    if path_is_within(&common_dir, wt_path) || path_is_within(&common_dir, admin_dir) {
        return Err("admin_commondir_inside_deleted_root".into());
    }
    Ok(common_dir)
}

#[cfg(windows)]
fn inspect_clean_submodule_gitdir(
    sub_git_dir: &Path,
    wt_path: &Path,
) -> Result<SubmoduleGitdirFingerprint, String> {
    match inspect_plain_path(sub_git_dir) {
        Ok(PlainPathKind::Dir) => {}
        _ => return Err("submodule_gitdir_reparse_or_not_dir".into()),
    }

    let wt_reg_dir = sub_git_dir.join("worktrees");
    match inspect_plain_path(&wt_reg_dir) {
        Ok(PlainPathKind::Dir) => {
            let mut rd = fs::read_dir(rio::win32_fs_path(&wt_reg_dir).as_ref())
                .map_err(|_| "submodule_has_linked_worktrees_refused".to_string())?;
            if rd
                .next()
                .transpose()
                .map_err(|_| "submodule_has_linked_worktrees_refused".to_string())?
                .is_some()
            {
                return Err("submodule_has_linked_worktrees_refused".into());
            }
        }
        Ok(_) => return Err("submodule_has_linked_worktrees_refused".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("submodule_has_linked_worktrees_refused".into()),
    }

    for marker in [
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_HEAD",
        "rebase-merge",
        "rebase-apply",
    ] {
        match fs::symlink_metadata(rio::win32_fs_path(&sub_git_dir.join(marker)).as_ref()) {
            Ok(_) => return Err("submodule_in_progress_op_refused".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("submodule_in_progress_op_refused".into()),
        }
    }

    // INVARIANT: Keep git args free of `\\?\` verbatim prefixes, and pin `--work-tree` to `gd_s` so ref/index checks never fail when relative `core.worktree` points to a deinitialized or already-deleted worktree.
    let gd_s = sub_git_dir.to_string_lossy().into_owned();
    let cfg_path = sub_git_dir.join("config");
    match inspect_plain_path(&cfg_path) {
        Ok(PlainPathKind::File) => {
            let cfg_s = cfg_path.to_string_lossy().into_owned();
            let (rc_cfg, out_cfg, _) = run_git_longpaths_probe(
                "",
                &["config", "--file", &cfg_s, "--get", "core.worktree"],
            );
            if rc_cfg != 0 && rc_cfg != 1 {
                return Err("submodule_config_unreadable".into());
            }
            if rc_cfg == 0 && !out_cfg.trim().is_empty() {
                let abs_wt = resolve_path_against(sub_git_dir, &out_cfg);
                if fs::symlink_metadata(rio::win32_fs_path(&abs_wt).as_ref()).is_ok()
                    && !path_is_within(&abs_wt, wt_path)
                {
                    return Err("submodule_external_worktree_refused".into());
                }
            }
        }
        Ok(_) => return Err("submodule_config_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("submodule_config_unreadable".into()),
    }

    let run_gd = |extra: &[&str]| -> (i32, String, String) {
        let mut args = Vec::with_capacity(4 + extra.len());
        args.extend_from_slice(&["--git-dir", &gd_s, "--work-tree", &gd_s]);
        args.extend_from_slice(extra);
        run_git_longpaths_probe("", &args)
    };

    let (rc_head, out_head, _) = run_gd(&["rev-parse", "--verify", "-q", "HEAD"]);
    let head_oid = out_head.trim().to_string();
    if rc_head != 0 || !crate::cwg_common::is_git_oid(&head_oid) {
        return Err("submodule_unborn_head_refused".into());
    }

    match fs::symlink_metadata(rio::win32_fs_path(&sub_git_dir.join("index")).as_ref()) {
        Ok(_) => {
            let (rc_idx, _, _) = run_gd(&["diff-index", "--cached", "--quiet", "HEAD"]);
            if rc_idx != 0 {
                return Err("submodule_dirty_index_refused".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("submodule_dirty_index_refused".into()),
    }

    let (rc_refs, out_refs, _) = run_gd(&["for-each-ref", "--format=%(objectname) %(refname)"]);
    if rc_refs != 0 {
        return Err("submodule_refs_unreadable".into());
    }
    let mut seen_oids: HashSet<String> = HashSet::new();
    seen_oids.insert(head_oid.clone());
    let mut refs: Vec<(String, String)> = Vec::new();
    for line in out_refs.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Some((oid, refname)) = t.split_once(' ') else {
            return Err("submodule_refs_unreadable".into());
        };
        let oid_t = oid.trim();
        let ref_t = refname.trim();
        if !crate::cwg_common::is_git_oid(oid_t) || ref_t.is_empty() {
            return Err("submodule_refs_unreadable".into());
        }
        seen_oids.insert(oid_t.to_string());
        refs.push((oid_t.to_string(), ref_t.to_string()));
    }

    let (rc_rl, out_rl, _) = run_gd(&["rev-list", "--no-walk", "--reflog"]);
    if rc_rl != 0 {
        return Err("submodule_reflog_unreadable".into());
    }
    let mut reflog_oids: Vec<String> = Vec::new();
    for line in out_rl.lines() {
        let t = line.trim();
        if crate::cwg_common::is_git_oid(t)
            && !t.bytes().all(|b| b == b'0')
            && seen_oids.insert(t.to_string())
        {
            reflog_oids.push(t.to_string());
        }
    }

    Ok(SubmoduleGitdirFingerprint {
        head_oid,
        refs,
        reflog_oids,
    })
}

#[cfg(windows)]
fn relative_gitdir_label(sub_git_dir: &Path, wt_path: &Path, admin_dir: &Path) -> String {
    let sub_abs = rio::resolve_abs_path(sub_git_dir);
    let sub_comps: Vec<String> = sub_abs
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    for root in [admin_dir, wt_path] {
        let root_abs = rio::resolve_abs_path(root);
        let root_comps: Vec<String> = root_abs
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if sub_comps.len() > root_comps.len()
            && sub_comps[..root_comps.len()]
                .iter()
                .zip(root_comps.iter())
                .all(|(a, b)| a.to_lowercase() == b.to_lowercase())
        {
            return sub_comps[root_comps.len()..].join("/");
        }
    }
    sub_git_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("submod")
        .to_string()
}

#[cfg(windows)]
fn preserve_submodule_gitdir_to_backup(
    sub_git_dir: &Path,
    gitdir_label: &str,
    common_git_dir: &Path,
    snap_id: &str,
    seq: usize,
    fp: &SubmoduleGitdirFingerprint,
) -> Result<SubmoduleSnapshotRecord, String> {
    let gd_s = sub_git_dir.to_string_lossy().into_owned();
    let (rc_fmt, out_fmt, _) = run_git_longpaths_probe(
        "",
        &[
            "--git-dir",
            &gd_s,
            "--work-tree",
            &gd_s,
            "rev-parse",
            "--show-object-format",
        ],
    );
    let obj_fmt = out_fmt.trim();
    if rc_fmt != 0 || !matches!(obj_fmt, "sha1" | "sha256") {
        return Err("submodule_object_format_unreadable".into());
    }

    let fold_gd = rio::fold_path(&rio::resolve_abs_path(sub_git_dir).to_string_lossy());
    let gd_hash = rio::sha256_hex(fold_gd.as_bytes());
    let key_base = rio::safe_key(gitdir_label, "submod");
    let short_base = truncate_chars(&key_base, 48);
    let submod_store = common_git_dir.join("worktree-guard").join("submodules");
    let bak_dir = submod_store.join(format!("{}-{}.git", short_base, &gd_hash[..8]));
    let bak_s = bak_dir.to_string_lossy().into_owned();

    match inspect_plain_path(&bak_dir) {
        Ok(PlainPathKind::Dir) => {
            if inspect_plain_path(&bak_dir.join("HEAD")).ok() != Some(PlainPathKind::File)
                || inspect_plain_path(&bak_dir.join("objects")).ok() != Some(PlainPathKind::Dir)
            {
                return Err("submodule_backup_repo_corrupt".into());
            }
            let (rc_bf, out_bf, _) = run_git_longpaths_probe(
                "",
                &["--git-dir", &bak_s, "rev-parse", "--show-object-format"],
            );
            if rc_bf != 0 || out_bf.trim() != obj_fmt {
                return Err("submodule_backup_format_mismatch".into());
            }
        }
        Ok(_) => return Err("submodule_backup_repo_corrupt".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(rio::win32_fs_path(&submod_store).as_ref())
                .map_err(|_| "submodule_backup_init_failed".to_string())?;
            let (rc_init, _, _) = run_git_longpaths_probe(
                "",
                &["init", "--bare", "--object-format", obj_fmt, &bak_s],
            );
            if rc_init != 0 {
                return Err("submodule_backup_init_failed".into());
            }
        }
        Err(_) => return Err("submodule_backup_init_failed".into()),
    }

    let (rc_rev, rev_list_bytes, _) = rio::run_git_raw(
        "",
        &[
            "-c",
            "core.longpaths=true",
            "--git-dir",
            &gd_s,
            "--work-tree",
            &gd_s,
            "rev-list",
            "--objects",
            "HEAD",
            "--all",
            "--reflog",
        ],
        SNAPSHOT_PROBE_TIMEOUT,
        None,
        &[("LC_ALL", "C")],
    );
    if rc_rev != 0 || rev_list_bytes.is_empty() {
        return Err("submodule_backup_object_enum_failed".into());
    }

    let pack_dir = bak_dir.join("objects").join("pack");
    fs::create_dir_all(rio::win32_fs_path(&pack_dir).as_ref())
        .map_err(|_| "submodule_backup_packdir_failed".to_string())?;
    let pack_seq = SUBMOD_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe_snap = rio::safe_key(snap_id, "subsnap");
    let pack_base = pack_dir.join(format!("pack-cwg-{}-{}-{}", safe_snap, seq, pack_seq));
    let pack_base_s = pack_base.to_string_lossy().into_owned();
    let (rc_pack, _, _) = rio::run_git_raw(
        "",
        &[
            "-c",
            "core.longpaths=true",
            "--git-dir",
            &gd_s,
            "--work-tree",
            &gd_s,
            "pack-objects",
            "-q",
            &pack_base_s,
        ],
        WORKTREE_REMOVE_TIMEOUT_SECS,
        Some(&rev_list_bytes),
        &[("LC_ALL", "C")],
    );
    if rc_pack != 0 {
        return Err("submodule_backup_pack_failed".into());
    }

    let bak_shallow = bak_dir.join("shallow");
    let src_shallow = sub_git_dir.join("shallow");
    let mut shallow_cands: BTreeSet<String> = BTreeSet::new();
    for sp in [&bak_shallow, &src_shallow] {
        match fs::read_to_string(rio::win32_fs_path(sp).as_ref()) {
            Ok(txt) => {
                for line in txt.lines() {
                    let t = line.trim();
                    if crate::cwg_common::is_git_oid(t) {
                        shallow_cands.insert(t.to_string());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("submodule_backup_shallow_unreadable".into()),
        }
    }
    if !shallow_cands.is_empty() {
        let mut kept_shallow: BTreeSet<String> = BTreeSet::new();
        for s in shallow_cands {
            let (rc_cat, cat_out, _) =
                run_git_longpaths_probe("", &["--git-dir", &bak_s, "cat-file", "-p", &s]);
            if rc_cat != 0 {
                return Err("submodule_backup_shallow_verify_failed".into());
            }
            let mut has_missing_parent = false;
            for line in cat_out.lines() {
                let trimmed = line.trim_end_matches('\r');
                if trimmed.is_empty() {
                    // INVARIANT: Commit headers terminate at the first blank line; ignore commit message body lines.
                    break;
                }
                if let Some(parent_oid) = trimmed.strip_prefix("parent ").map(str::trim) {
                    let spec = format!("{}^{{commit}}", parent_oid);
                    let (rc_p, _, _) =
                        run_git_longpaths_probe("", &["--git-dir", &bak_s, "cat-file", "-e", &spec]);
                    if rc_p != 0 {
                        has_missing_parent = true;
                        break;
                    }
                }
            }
            if has_missing_parent {
                kept_shallow.insert(s);
            }
        }
        if kept_shallow.is_empty() {
            match fs::remove_file(rio::win32_fs_path(&bak_shallow).as_ref()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("submodule_backup_shallow_write_failed".into()),
            }
        } else {
            let mut buf = String::new();
            for s in &kept_shallow {
                buf.push_str(s);
                buf.push('\n');
            }
            fs::write(rio::win32_fs_path(&bak_shallow).as_ref(), buf.as_bytes())
                .map_err(|_| "submodule_backup_shallow_write_failed".to_string())?;
        }
    }

    let mut ref_prefix = String::new();
    let mut refs_created = false;
    for attempt in 0..16u32 {
        let cand = if attempt == 0 {
            format!("refs/wip/{}-{}", safe_snap, seq)
        } else {
            format!("refs/wip/{}-{}-r{}", safe_snap, seq, attempt)
        };
        let check_ns = format!("{}/", cand);
        let (rc_ex, out_ex, _) = run_git_longpaths_probe(
            "",
            &["--git-dir", &bak_s, "for-each-ref", "--format=%(refname)", &check_ns],
        );
        if rc_ex != 0 {
            return Err("submodule_backup_updateref_failed".into());
        }
        if !out_ex.trim().is_empty() {
            continue;
        }
        // INVARIANT: `git update-ref --stdin` requires LF (`\n`), never CRLF; `create` forbids overwriting earlier backup refs.
        let mut ref_payload = format!("create {}/HEAD {}\n", cand, fp.head_oid);
        for (oid, refname) in &fp.refs {
            ref_payload.push_str(&format!("create {}/{} {}\n", cand, refname, oid));
        }
        for (i, roid) in fp.reflog_oids.iter().enumerate() {
            ref_payload.push_str(&format!("create {}/reflog/{} {}\n", cand, i, roid));
        }
        let (rc_upd, _, _) = rio::run_git_raw(
            "",
            &[
                "-c",
                "core.longpaths=true",
                "--git-dir",
                &bak_s,
                "update-ref",
                "--stdin",
            ],
            SNAPSHOT_PROBE_TIMEOUT,
            Some(ref_payload.as_bytes()),
            &[("LC_ALL", "C")],
        );
        if rc_upd == 0 {
            ref_prefix = cand;
            refs_created = true;
            break;
        }
        let (rc_post, out_post, _) = run_git_longpaths_probe(
            "",
            &["--git-dir", &bak_s, "for-each-ref", "--format=%(refname)", &check_ns],
        );
        if rc_post == 0 && !out_post.trim().is_empty() {
            continue;
        }
        return Err("submodule_backup_updateref_failed".into());
    }
    if !refs_created {
        return Err("submodule_backup_ref_collision".into());
    }

    let head_ref = format!("{}/HEAD", ref_prefix);
    let (rc_chk_head, out_chk_head, _) =
        run_git_longpaths_probe("", &["--git-dir", &bak_s, "rev-parse", "--verify", "-q", &head_ref]);
    if rc_chk_head != 0 || out_chk_head.trim() != fp.head_oid {
        return Err("submodule_backup_verify_failed".into());
    }

    let mut unique_oids: BTreeSet<&str> = BTreeSet::new();
    unique_oids.insert(fp.head_oid.as_str());
    for (oid, _) in &fp.refs {
        unique_oids.insert(oid.as_str());
    }
    for roid in &fp.reflog_oids {
        unique_oids.insert(roid.as_str());
    }
    let mut batch_in = String::new();
    for oid in &unique_oids {
        batch_in.push_str(oid);
        batch_in.push('\n');
    }
    let (rc_batch, raw_batch, _) = rio::run_git_raw(
        "",
        &[
            "-c",
            "core.longpaths=true",
            "--git-dir",
            &bak_s,
            "cat-file",
            "--batch-check",
        ],
        SNAPSHOT_PROBE_TIMEOUT,
        Some(batch_in.as_bytes()),
        &[("LC_ALL", "C")],
    );
    let batch_out = String::from_utf8_lossy(&raw_batch);
    let batch_lines: Vec<&str> = batch_out.lines().map(|l| l.trim_end_matches('\r')).collect();
    if rc_batch != 0
        || batch_lines.len() != unique_oids.len()
        || batch_lines.iter().any(|l| l.ends_with(" missing"))
    {
        return Err("submodule_backup_verify_failed".into());
    }

    Ok(SubmoduleSnapshotRecord {
        gitdir_label: gitdir_label.to_string(),
        backup_repo: rio::normalize_path(&bak_s),
        ref_prefix,
        head: fp.head_oid.clone(),
    })
}

#[cfg(windows)]
fn collect_nested_module_gitdirs(
    container_git_dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let modules_dir = container_git_dir.join("modules");
    match admin_modules_entry_kind(&modules_dir)? {
        AdminModulesEntry::Missing => return Ok(()),
        AdminModulesEntry::Dir => {}
        AdminModulesEntry::File | AdminModulesEntry::Other => {
            // SAFETY: Non-dir/vanished entries under `modules` fail closed with `admin_modules_reparse`.
            return Err("admin_modules_reparse".into());
        }
    }
    let mut stack = vec![(modules_dir, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_ADMIN_MODULES_DEPTH {
            return Err("admin_modules_depth_exceeded".into());
        }
        if admin_modules_entry_kind(&dir)? != AdminModulesEntry::Dir {
            return Err("admin_modules_reparse".into());
        }
        let head_is_file = admin_modules_entry_kind(&dir.join("HEAD"))? == AdminModulesEntry::File;
        let objs_is_dir =
            admin_modules_entry_kind(&dir.join("objects"))? == AdminModulesEntry::Dir;
        let commondir_is_file =
            admin_modules_entry_kind(&dir.join("commondir"))? == AdminModulesEntry::File;
        if head_is_file && (objs_is_dir || commondir_is_file) {
            out.push(dir.clone());
            let nested_mod = dir.join("modules");
            match admin_modules_entry_kind(&nested_mod)? {
                AdminModulesEntry::Missing => {}
                AdminModulesEntry::Dir => stack.push((nested_mod, depth + 1)),
                AdminModulesEntry::File | AdminModulesEntry::Other => {
                    return Err("admin_modules_reparse".into());
                }
            }
        } else {
            let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref())
                .map_err(|_| "admin_modules_unreadable".to_string())?;
            for ent_res in rd {
                let ent = ent_res.map_err(|_| "admin_modules_unreadable".to_string())?;
                let child = dir.join(ent.file_name());
                match admin_modules_entry_kind(&child)? {
                    AdminModulesEntry::Dir => stack.push((child, depth + 1)),
                    AdminModulesEntry::File
                    | AdminModulesEntry::Other
                    | AdminModulesEntry::Missing => {
                        return Err("admin_modules_unexpected_entry".into());
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn preserve_gitdirs_and_nested(
    state: &mut SubmoduleBackupState<'_>,
    initial_gds: &[PathBuf],
) -> Result<(), String> {
    let mut stack: Vec<PathBuf> = initial_gds.to_vec();
    while let Some(gd) = stack.pop() {
        let key = rio::fold_path(&rio::resolve_abs_path(&gd).to_string_lossy());
        if !state.preserved_gitdirs.contains_key(&key) {
            let fp = inspect_clean_submodule_gitdir(&gd, state.wt_path)?;
            let seq = state.snapshots.len();
            let label = relative_gitdir_label(&gd, state.wt_path, state.admin_dir);
            let rec = preserve_submodule_gitdir_to_backup(
                &gd,
                &label,
                state.common_git_dir,
                &state.snap_id,
                seq,
                &fp,
            )?;
            state.preserved_gitdirs.insert(key, fp);
            state.snapshots.push(rec);
        }
        let mut nested = Vec::new();
        collect_nested_module_gitdirs(&gd, &mut nested)?;
        stack.extend(nested);
    }
    Ok(())
}

#[cfg(windows)]
fn verify_preserved_container_unchanged(
    container_git_dir: &Path,
    include_container_self: bool,
    state: &SubmoduleBackupState<'_>,
) -> Result<(), String> {
    let mut gds = Vec::new();
    if include_container_self {
        gds.push(container_git_dir.to_path_buf());
    }
    collect_nested_module_gitdirs(container_git_dir, &mut gds)?;
    for gd in gds {
        let key = rio::fold_path(&rio::resolve_abs_path(&gd).to_string_lossy());
        let recorded = state
            .preserved_gitdirs
            .get(&key)
            .ok_or_else(|| "submodule_changed_during_removal".to_string())?;
        let current = inspect_clean_submodule_gitdir(&gd, state.wt_path)?;
        if &current != recorded {
            return Err("submodule_changed_during_removal".into());
        }
    }
    Ok(())
}

fn unlocked_linked_worktree_admin_dir(wt_path: &Path) -> Option<PathBuf> {
    let dot_git = wt_path.join(".git");
    if inspect_plain_path(&dot_git).ok() != Some(PlainPathKind::File) {
        return None;
    }
    let raw = fs::read_to_string(rio::win32_fs_path(&dot_git).as_ref()).ok()?;
    let rel_or_abs = raw.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if rel_or_abs.is_empty() {
        return None;
    }
    let admin_dir = resolve_path_against(wt_path, rel_or_abs);
    if !admin_dir.is_dir()
        || admin_dir.parent().and_then(|p| p.file_name()) != Some(std::ffi::OsStr::new("worktrees"))
        || admin_dir.join("locked").exists()
    {
        return None;
    }
    Some(admin_dir)
}

#[cfg(windows)]
fn is_physical_delete_failure(err_rm: &str, wt_path: &Path) -> bool {
    let lower = err_rm.to_ascii_lowercase();
    if lower.contains("contains modified or untracked files")
        || lower.contains("use --force")
        || lower.contains("use 'remove -f")
        || lower.contains("locked working tree")
        || lower.contains("is locked")
        || lower.contains("submodule")
        || lower.contains("is a main working tree")
        || lower.contains("is not a working tree")
    {
        return false;
    }
    fs::symlink_metadata(rio::win32_fs_path(&wt_path.join(".git")).as_ref()).is_err()
        || lower.contains("failed to delete")
        || lower.contains("unable to unlink")
}

#[cfg(windows)]
fn load_preserved_tree_blobs(anchor: &str, commit_oid: &str) -> Option<HashMap<String, (String, String)>> {
    let (rc, raw_out, _) =
        rio::run_git_raw(anchor, &["ls-tree", "-r", "-z", commit_oid], SNAPSHOT_PROBE_TIMEOUT, None, &[]);
    if rc != 0 {
        return None;
    }
    let mut blobs = HashMap::new();
    for rec in raw_out.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let tab = rec.iter().position(|&b| b == b'\t')?;
        let meta_s = std::str::from_utf8(&rec[..tab]).ok()?;
        let rel = std::str::from_utf8(&rec[tab + 1..]).ok()?;
        let mut parts = meta_s.split_whitespace();
        let (Some(mode), Some(kind), Some(oid)) = (parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        if kind == "blob" || (kind == "commit" && mode == "160000") {
            blobs.insert(rel.to_string(), (mode.to_string(), oid.to_string()));
        }
    }
    Some(blobs)
}

#[cfg(windows)]
const MAX_HELD_DELETE_HANDLES: usize = 4096;

fn admin_dir_matches_worktree(admin_dir: &Path, wt_path: &Path) -> bool {
    fs::read_to_string(rio::win32_fs_path(&admin_dir.join("gitdir")).as_ref())
        .ok()
        .and_then(|s| {
            let raw = s.lines().next()?.trim();
            let abs_gd = resolve_path_against(admin_dir, raw);
            abs_gd.parent().map(|p| same_dir_path(p, wt_path))
        })
        .unwrap_or(false)
}

#[cfg(windows)]
fn open_and_verify_preserved_file(
    hash_cwd: &str,
    rel: &str,
    full: &Path,
    preserved_blobs: &HashMap<String, (String, String)>,
) -> Result<(fs::File, u32), String> {
    const MAX_VERIFY_BLOB_BYTES: u64 = 128 * 1024 * 1024;
    let Some((mode, expected_oid)) = preserved_blobs.get(rel) else {
        return Err("unpreserved_missing_entry".into());
    };
    if mode != "100644" && mode != "100755" {
        return Err("unpreserved_non_regular_mode".into());
    }
    let (mut file, size, attrs) = win32_sqlite::open_exclusive_plain_file_for_delete(full)?;
    if size > MAX_VERIFY_BLOB_BYTES {
        return Err("unpreserved_file_too_large".into());
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 != size {
        return Err("size_mismatch".into());
    }
    let raw_ok = crate::cwg_common::git_blob_oid_for_bytes(&bytes, expected_oid.len()).as_deref()
        == Some(expected_oid.as_str());
    if raw_ok {
        return Ok((file, attrs));
    }
    if !hash_cwd.is_empty() {
        let path_flag = format!("--path={}", rel);
        let (rc_flt, out_flt, _) = rio::run_git_raw(
            hash_cwd,
            &["-c", "core.protectNTFS=false", "hash-object", "--stdin", &path_flag],
            10.0,
            Some(&bytes),
            &[],
        );
        if rc_flt == 0 && String::from_utf8_lossy(&out_flt).trim() == expected_oid {
            return Ok((file, attrs));
        }
    }
    Err("worktree_changed_after_snapshot".into())
}

#[cfg(windows)]
fn flush_verified_handles(handles: &mut Vec<(fs::File, u32)>) -> Result<(), String> {
    for (file, attrs) in handles.drain(..) {
        win32_sqlite::mark_open_file_for_delete(&file, attrs)?;
        drop(file);
    }
    Ok(())
}

#[cfg(windows)]
fn verify_preserved_file_symlink(
    rel: &str,
    child: &Path,
    preserved_blobs: &HashMap<String, (String, String)>,
) -> Result<(), String> {
    let Some((mode, expected_oid)) = preserved_blobs.get(rel) else {
        return Err("unexpected_reparse_point".into());
    };
    if mode != "120000" {
        return Err("unexpected_reparse_point".into());
    }
    let target = fs::read_link(rio::win32_fs_path(child).as_ref()).map_err(|e| e.to_string())?;
    if crate::cwg_common::git_blob_oid_for_bytes(
        target.to_string_lossy().as_bytes(),
        expected_oid.len(),
    )
    .as_deref()
        != Some(expected_oid.as_str())
    {
        return Err("worktree_changed_after_snapshot".into());
    }
    Ok(())
}

#[cfg(windows)]
fn worktree_index_sha256(admin_dir: &Path) -> Result<Option<String>, String> {
    let idx = admin_dir.join("index");
    let fs_idx = rio::win32_fs_path(&idx);
    match fs::read(fs_idx.as_ref()) {
        Ok(bytes) => Ok(Some(rio::sha256_hex(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("index_read_failed".into()),
    }
}

#[cfg(windows)]
fn check_index_sha_unchanged(
    expected_index_sha: Option<(&Path, &Option<String>)>,
) -> Result<(), String> {
    if let Some((adm_dir, exp_sha)) = expected_index_sha {
        if &worktree_index_sha256(adm_dir)? != exp_sha {
            return Err("worktree_changed_after_snapshot".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_clean_submodule(
    sub_path: &Path,
    expected_oid: &str,
    state: &mut SubmoduleBackupState<'_>,
    depth: usize,
) -> Result<VerifiedSubmodule, String> {
    if depth == 0 {
        return Err("submodule_depth_exceeded".into());
    }
    let sub_s = sub_path.to_string_lossy().into_owned();
    let dot_git = sub_path.join(".git");
    let dot_git_is_dir = match inspect_plain_path(&dot_git) {
        Ok(PlainPathKind::Reparse) => return Err("submodule_dot_git_reparse".into()),
        Ok(PlainPathKind::Dir) => true,
        Ok(PlainPathKind::File) => false,
        Ok(PlainPathKind::Other) => return Err("submodule_invalid_dot_git".into()),
        Err(_) => return Err("submodule_missing_dot_git".into()),
    };
    let (sub_git_dir, sub_common_dir) = resolve_submodule_git_dirs(sub_path)?;
    if same_dir_path(&sub_git_dir, state.admin_dir) {
        return Err("submodule_gitdir_is_parent".into());
    }
    if rio::git_head_oid(&sub_s) != expected_oid {
        return Err("submodule_head_mismatch".into());
    }
    let (rc_st, out_st, _) =
        run_git_longpaths_probe(&sub_s, &["status", "--porcelain=v1", "--ignore-submodules=none"]);
    if rc_st != 0 || !out_st.trim().is_empty() {
        return Err("dirty_submodule_refused".into());
    }
    let will_destroy_gitdir = dot_git_is_dir
        || path_is_within(&sub_git_dir, state.wt_path)
        || path_is_within(&sub_git_dir, state.admin_dir)
        || path_is_within(&sub_common_dir, state.wt_path)
        || path_is_within(&sub_common_dir, state.admin_dir);
    if will_destroy_gitdir {
        let mut gds_to_preserve = vec![sub_git_dir.clone()];
        if !same_dir_path(&sub_common_dir, &sub_git_dir)
            && (path_is_within(&sub_common_dir, state.wt_path)
                || path_is_within(&sub_common_dir, state.admin_dir))
        {
            gds_to_preserve.push(sub_common_dir);
        }
        preserve_gitdirs_and_nested(state, &gds_to_preserve)?;
    }
    let sub_blobs = load_preserved_tree_blobs(&sub_s, expected_oid)
        .ok_or_else(|| "submodule_tree_unreadable".to_string())?;
    let sub_index_sha = worktree_index_sha256(&sub_git_dir)?;
    if sub_blobs.values().any(|(m, _)| m == "160000") {
        // INVARIANT: Return map is intentionally discarded here because nested pre-validation only enforces zero-deletion depth/safety/preservation before parent handle flush; recursive `remove_verified_tree_contents` re-verifies nested submodules right before descending into them.
        let _ = preverify_populated_submodules_in_tree(
            sub_path,
            &sub_blobs,
            state,
            depth - 1,
        )?;
    }
    Ok(VerifiedSubmodule {
        path: sub_path.to_path_buf(),
        blobs: sub_blobs,
        git_dir: sub_git_dir,
        index_sha: sub_index_sha,
        dot_git_is_dir,
    })
}

#[cfg(windows)]
fn preverify_populated_submodules_in_tree(
    root: &Path,
    blobs: &HashMap<String, (String, String)>,
    state: &mut SubmoduleBackupState<'_>,
    depth: usize,
) -> Result<HashMap<String, VerifiedSubmodule>, String> {
    let mut sub_keys: Vec<&String> = blobs
        .iter()
        .filter(|(_, (m, _))| m == "160000")
        .map(|(k, _)| k)
        .collect();
    sub_keys.sort();
    let mut out = HashMap::new();
    for rel in sub_keys {
        let expected_oid = blobs[rel].1.as_str();
        let comps: Vec<&str> = rel.split('/').collect();
        if comps.is_empty() || comps.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
            return Err("invalid_entry_name".into());
        }
        let mut cur = root.to_path_buf();
        let mut missing = false;
        for comp in &comps[..comps.len() - 1] {
            cur.push(comp);
            match inspect_plain_path(&cur) {
                Ok(PlainPathKind::Dir) => {}
                Ok(_) => return Err("unexpected_dir_reparse_point".into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing = true;
                    break;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        if missing {
            continue;
        }
        let sub_path = cur.join(comps[comps.len() - 1]);
        match inspect_plain_path(&sub_path) {
            Ok(PlainPathKind::Reparse) => return Err("unexpected_reparse_point".into()),
            Ok(PlainPathKind::Dir) => {}
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        }
        match fs::symlink_metadata(rio::win32_fs_path(&sub_path.join(".git")).as_ref()) {
            Ok(_) => {
                let verified = verify_clean_submodule(&sub_path, expected_oid, state, depth)?;
                out.insert(rel.clone(), verified);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum GitMetaDirKind {
    SubmoduleDotGit,
    WorktreeAdminDir,
}

#[cfg(windows)]
impl GitMetaDirKind {
    fn reparse_err(self) -> &'static str {
        match self {
            Self::SubmoduleDotGit => "submodule_dot_git_reparse",
            Self::WorktreeAdminDir => "admin_dir_reparse",
        }
    }

    fn invalid_err(self) -> &'static str {
        match self {
            Self::SubmoduleDotGit => "submodule_invalid_dot_git",
            Self::WorktreeAdminDir => "admin_dir_invalid_entry",
        }
    }
}

#[cfg(windows)]
fn flush_handles_if_full(
    handles: &mut Vec<(fs::File, u32)>,
    expected_index_sha: Option<(&Path, &Option<String>)>,
) -> Result<(), String> {
    if handles.len() >= MAX_HELD_DELETE_HANDLES {
        check_index_sha_unchanged(expected_index_sha)?;
        flush_verified_handles(handles)?;
    }
    Ok(())
}

#[cfg(windows)]
fn delete_plain_file_exclusive(path: &Path) -> Result<(), String> {
    let (file, _, attrs) = win32_sqlite::open_exclusive_plain_file_for_delete(path)?;
    win32_sqlite::mark_open_file_for_delete(&file, attrs)?;
    drop(file);
    Ok(())
}

#[cfg(windows)]
fn next_walk_entry(
    dir: &Path,
    rel_prefix: &str,
    name: &std::ffi::OsStr,
    allow_root_dot_git: bool,
) -> Result<Option<(String, PathBuf)>, String> {
    if name == ".git" {
        if allow_root_dot_git && rel_prefix.is_empty() {
            return Ok(None);
        }
        return Err("nested_git_encountered".into());
    }
    let name_s = name.to_string_lossy();
    if name_s.contains('\\') || name_s.contains('/') || name_s.contains('\0') {
        return Err("invalid_entry_name".into());
    }
    let rel = if rel_prefix.is_empty() {
        name_s.into_owned()
    } else {
        format!("{}/{}", rel_prefix, name_s)
    };
    Ok(Some((rel, dir.join(name))))
}

#[cfg(windows)]
fn cleanup_matched_admin_dir(
    admin_dir: &Path,
    wt_path: &Path,
    state_opt: Option<&SubmoduleBackupState<'_>>,
) -> Result<(), String> {
    if admin_dir.exists() && admin_dir_matches_worktree(admin_dir, wt_path) {
        if let Some(state) = state_opt {
            verify_preserved_container_unchanged(admin_dir, false, state)?;
        } else {
            let mut mod_gds = Vec::new();
            collect_nested_module_gitdirs(admin_dir, &mut mod_gds)?;
            if !mod_gds.is_empty() {
                let common_git_dir = resolve_worktree_common_git_dir(admin_dir, wt_path)?;
                let mut temp_state = SubmoduleBackupState {
                    wt_path,
                    admin_dir,
                    common_git_dir: &common_git_dir,
                    snap_id: make_unique_snap_id(wt_path),
                    preserved_gitdirs: HashMap::new(),
                    snapshots: Vec::new(),
                };
                preserve_gitdirs_and_nested(&mut temp_state, &mod_gds)?;
                verify_preserved_container_unchanged(admin_dir, false, &temp_state)?;
            }
        }
        mark_pending_admin_deletion_committed(wt_path, admin_dir);
        remove_plain_git_meta_dir(admin_dir, GitMetaDirKind::WorktreeAdminDir)?;
    }
    Ok(())
}

#[cfg(windows)]
fn remove_plain_git_meta_dir(meta_dir: &Path, kind: GitMetaDirKind) -> Result<(), String> {
    let mut dirs = Vec::new();
    let mut handles: Vec<(fs::File, u32)> = Vec::new();
    let mut stack = vec![meta_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if inspect_plain_path(&dir).map_err(|e| e.to_string())? != PlainPathKind::Dir {
            return Err(kind.reparse_err().into());
        }
        dirs.push(dir.clone());
        let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref()).map_err(|e| e.to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|e| e.to_string())?;
            let child = dir.join(ent.file_name());
            match inspect_plain_path(&child).map_err(|e| e.to_string())? {
                PlainPathKind::Reparse => return Err(kind.reparse_err().into()),
                PlainPathKind::Dir => stack.push(child),
                PlainPathKind::File => {
                    flush_handles_if_full(&mut handles, None)?;
                    let (hf, _, ha) = win32_sqlite::open_exclusive_plain_file_for_delete(&child)?;
                    handles.push((hf, ha));
                }
                PlainPathKind::Other => return Err(kind.invalid_err().into()),
            }
        }
    }
    flush_verified_handles(&mut handles)?;
    for dir in dirs.into_iter().rev() {
        fs::remove_dir(rio::win32_fs_path(&dir).as_ref()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(windows)]
struct VerifiedSubmodule {
    path: PathBuf,
    blobs: HashMap<String, (String, String)>,
    git_dir: PathBuf,
    index_sha: Option<String>,
    dot_git_is_dir: bool,
}

#[cfg(windows)]
fn remove_verified_tree_contents(
    tree_cwd: &str,
    root: &Path,
    state: &mut SubmoduleBackupState<'_>,
    preserved_blobs: &HashMap<String, (String, String)>,
    expected_index_sha: Option<(&Path, &Option<String>)>,
    depth: usize,
) -> Result<(), String> {
    if depth == 0 {
        return Err("submodule_depth_exceeded".into());
    }
    let mut preverified_submodules = preverify_populated_submodules_in_tree(
        root,
        preserved_blobs,
        state,
        depth - 1,
    )?;
    let (rc_ign, raw_ign, _) = rio::run_git_raw(
        tree_cwd,
        &[
            "-c",
            "core.longpaths=true",
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
        ],
        SNAPSHOT_PROBE_TIMEOUT,
        None,
        &[("LC_ALL", "C")],
    );
    if rc_ign != 0 {
        return Err("git_ignored_scan_failed".into());
    }
    let mut ignored_set: HashSet<String> = HashSet::new();
    for rec in raw_ign.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let rel = std::str::from_utf8(rec).map_err(|_| "invalid_ignored_utf8".to_string())?;
        ignored_set.insert(rel.to_string());
    }

    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut verified_handles: Vec<(fs::File, u32)> = Vec::new();
    let mut ignored_handles: Vec<(fs::File, u32)> = Vec::new();
    let mut verified_symlinks: Vec<PathBuf> = Vec::new();
    let mut verified_submodules: Vec<VerifiedSubmodule> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        if inspect_plain_path(&dir).map_err(|e| e.to_string())? != PlainPathKind::Dir {
            return Err("unexpected_dir_reparse_point".into());
        }
        let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref()).map_err(|e| e.to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|e| e.to_string())?;
            let Some((rel, child)) = next_walk_entry(&dir, &rel_prefix, &ent.file_name(), true)? else {
                continue;
            };
            let fs_child = rio::win32_fs_path(&child);
            let cmeta = fs::symlink_metadata(fs_child.as_ref()).map_err(|e| e.to_string())?;
            if win32_sqlite::is_path_link_or_junction(&child, &cmeta) {
                if ignored_set.contains(&rel) && !cmeta.is_dir() {
                    verified_symlinks.push(child);
                } else {
                    verify_preserved_file_symlink(&rel, &child, preserved_blobs)?;
                    verified_symlinks.push(child);
                }
            } else if cmeta.is_dir() {
                let is_init_submod = preserved_blobs
                    .get(&rel)
                    .is_some_and(|(m, _)| m == "160000")
                    && fs::symlink_metadata(rio::win32_fs_path(&child.join(".git")).as_ref()).is_ok();
                if is_init_submod {
                    let sub_verified = if let Some(v) = preverified_submodules.remove(&rel) {
                        v
                    } else {
                        let sub_oid = preserved_blobs[&rel].1.as_str();
                        verify_clean_submodule(&child, sub_oid, state, depth - 1)?
                    };
                    verified_submodules.push(sub_verified);
                } else {
                    subdirs.push(child.clone());
                    stack.push((child, rel));
                }
            } else if cmeta.is_file() {
                if ignored_set.contains(&rel) {
                    flush_handles_if_full(&mut ignored_handles, expected_index_sha)?;
                    let (ig_f, _, ig_a) = win32_sqlite::open_exclusive_plain_file_for_delete(&child)?;
                    ignored_handles.push((ig_f, ig_a));
                } else {
                    flush_handles_if_full(&mut verified_handles, expected_index_sha)?;
                    let locked = open_and_verify_preserved_file(tree_cwd, &rel, &child, preserved_blobs)?;
                    verified_handles.push(locked);
                }
            } else {
                return Err("unsupported_entry_type".into());
            }
        }
    }

    check_index_sha_unchanged(expected_index_sha)?;
    flush_verified_handles(&mut verified_handles)?;
    flush_verified_handles(&mut ignored_handles)?;
    for sym in verified_symlinks {
        fs::remove_file(rio::win32_fs_path(&sym).as_ref()).map_err(|e| e.to_string())?;
    }
    for sub in verified_submodules {
        let sub_s = sub.path.to_string_lossy().into_owned();
        remove_verified_tree_contents(
            &sub_s,
            &sub.path,
            state,
            &sub.blobs,
            Some((&sub.git_dir, &sub.index_sha)),
            depth - 1,
        )?;
        let sub_dot_git = sub.path.join(".git");
        if sub.dot_git_is_dir {
            verify_preserved_container_unchanged(&sub_dot_git, true, state)?;
            remove_plain_git_meta_dir(&sub_dot_git, GitMetaDirKind::SubmoduleDotGit)?;
        } else {
            delete_plain_file_exclusive(&sub_dot_git)?;
        }
        fs::remove_dir(rio::win32_fs_path(&sub.path).as_ref())
            .map_err(|_| "concurrent_file_created_in_worktree".to_string())?;
    }
    for dir in subdirs.into_iter().rev() {
        fs::remove_dir(rio::win32_fs_path(&dir).as_ref())
            .map_err(|_| "concurrent_file_created_in_worktree".to_string())?;
    }
    let root_rd = fs::read_dir(rio::win32_fs_path(root).as_ref()).map_err(|e| e.to_string())?;
    for ent_res in root_rd {
        let ent = ent_res.map_err(|e| e.to_string())?;
        if ent.file_name() != ".git" {
            return Err("concurrent_file_created_in_worktree".into());
        }
    }
    check_index_sha_unchanged(expected_index_sha)?;
    Ok(())
}

#[cfg(windows)]
fn remove_verified_dirty_worktree_windows(
    wt: &str,
    wt_path: &Path,
    admin_dir: &Path,
    preserved_blobs: &HashMap<String, (String, String)>,
    expected_index_sha: &Option<String>,
) -> Result<Vec<SubmoduleSnapshotRecord>, (String, Vec<SubmoduleSnapshotRecord>)> {
    if admin_dir.join("locked").exists() {
        return Err(("worktree_locked".into(), Vec::new()));
    }
    if !admin_dir_matches_worktree(admin_dir, wt_path) {
        return Err(("admin_dir_mismatch".into(), Vec::new()));
    }
    let common_git_dir =
        resolve_worktree_common_git_dir(admin_dir, wt_path).map_err(|e| (e, Vec::new()))?;
    let mut state = SubmoduleBackupState {
        wt_path,
        admin_dir,
        common_git_dir: &common_git_dir,
        snap_id: make_unique_snap_id(wt_path),
        preserved_gitdirs: HashMap::new(),
        snapshots: Vec::new(),
    };
    let mut admin_mod_gds = Vec::new();
    collect_nested_module_gitdirs(admin_dir, &mut admin_mod_gds)
        .map_err(|e| (e, Vec::new()))?;
    if let Err(e) = preserve_gitdirs_and_nested(&mut state, &admin_mod_gds) {
        return Err((e, state.snapshots));
    }
    if let Err(e) = remove_verified_tree_contents(
        wt,
        wt_path,
        &mut state,
        preserved_blobs,
        Some((admin_dir, expected_index_sha)),
        MAX_SUBMODULE_TREE_DEPTH,
    ) {
        return Err((e, state.snapshots));
    }
    let dot_git = wt_path.join(".git");
    if fs::symlink_metadata(rio::win32_fs_path(&dot_git).as_ref()).is_ok() {
        if let Err(e) = delete_plain_file_exclusive(&dot_git) {
            return Err((e, state.snapshots));
        }
    }
    if fs::remove_dir(rio::win32_fs_path(wt_path).as_ref()).is_err() {
        return Err(("concurrent_file_created_in_worktree".into(), state.snapshots));
    }
    if let Err(e) = cleanup_matched_admin_dir(admin_dir, wt_path, Some(&state)) {
        return Err((e, state.snapshots));
    }
    if wt_path.exists() || admin_dir.exists() {
        return Err(("worktree_or_admin_dir_remains".into(), state.snapshots));
    }
    Ok(state.snapshots)
}

#[cfg(windows)]
fn remove_preserved_leftover_after_clean_delete(
    anchor: &str,
    wt_path: &Path,
    admin_dir: &Path,
    rm_args: &[&str],
    preserved_blobs: &HashMap<String, (String, String)>,
) -> Result<(), String> {
    if admin_dir.join("locked").exists() {
        return Err("worktree_locked".into());
    }
    let wt_s = wt_path.to_string_lossy().into_owned();
    let hash_cwd = if fs::symlink_metadata(rio::win32_fs_path(&wt_path.join(".git")).as_ref()).is_ok() {
        wt_s.as_str()
    } else {
        ""
    };
    let mut reserved_handles: Vec<(fs::File, u32)> = Vec::new();
    let mut reserved_dirs: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(wt_path.to_path_buf(), String::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref()).map_err(|e| e.to_string())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|e| e.to_string())?;
            let Some((rel, full)) = next_walk_entry(&dir, &rel_prefix, &ent.file_name(), true)? else {
                continue;
            };
            let kind = inspect_plain_path(&full).map_err(|e| e.to_string())?;
            if kind == PlainPathKind::Reparse {
                return Err("reparse_point_encountered".into());
            }
            let is_reserved = rio::path_has_win32_reserved_component(Path::new(&rel));
            if kind == PlainPathKind::Dir {
                if is_reserved {
                    reserved_dirs.push(full.clone());
                }
                stack.push((full, rel));
            } else if kind == PlainPathKind::File && is_reserved {
                flush_handles_if_full(&mut reserved_handles, None)?;
                reserved_handles.push(open_and_verify_preserved_file(
                    hash_cwd,
                    &rel,
                    &full,
                    preserved_blobs,
                )?);
            }
        }
    }
    if reserved_handles.is_empty() {
        return Err("no_preserved_reserved_files".into());
    }
    flush_verified_handles(&mut reserved_handles)?;
    for dir in reserved_dirs.into_iter().rev() {
        let _ = fs::remove_dir(rio::win32_fs_path(&dir).as_ref());
    }
    if fs::symlink_metadata(rio::win32_fs_path(&wt_path.join(".git")).as_ref()).is_ok() {
        let (rc2, _, err2) =
            rio::run_git_env(anchor, rm_args, WORKTREE_REMOVE_TIMEOUT_SECS, &[("LC_ALL", "C")]);
        if rc2 == 0 && !wt_path.exists() {
            return Ok(());
        }
        return Err(err2);
    }

    let mut plain_dirs = Vec::new();
    let mut plain_handles: Vec<(fs::File, u32)> = Vec::new();
    let mut pstack: Vec<(PathBuf, String)> = vec![(wt_path.to_path_buf(), String::new())];
    while let Some((dir, rel_prefix)) = pstack.pop() {
        if inspect_plain_path(&dir).map_err(|e| e.to_string())? != PlainPathKind::Dir {
            return Err("unexpected_dir_reparse_point".into());
        }
        let rd = fs::read_dir(rio::win32_fs_path(&dir).as_ref()).map_err(|e| e.to_string())?;
        plain_dirs.push(dir.clone());
        for ent_res in rd {
            let ent = ent_res.map_err(|e| e.to_string())?;
            let Some((rel, child)) = next_walk_entry(&dir, &rel_prefix, &ent.file_name(), false)? else {
                continue;
            };
            match inspect_plain_path(&child).map_err(|e| e.to_string())? {
                PlainPathKind::Reparse => return Err("unexpected_reparse_point".into()),
                PlainPathKind::Dir => pstack.push((child, rel)),
                PlainPathKind::File => {
                    flush_handles_if_full(&mut plain_handles, None)?;
                    plain_handles.push(open_and_verify_preserved_file(
                        "",
                        &rel,
                        &child,
                        preserved_blobs,
                    )?);
                }
                PlainPathKind::Other => return Err("unsupported_entry_type".into()),
            }
        }
    }
    flush_verified_handles(&mut plain_handles)?;
    for dir in plain_dirs.into_iter().rev() {
        fs::remove_dir(rio::win32_fs_path(&dir).as_ref())
            .map_err(|e| e.to_string())?;
    }
    cleanup_matched_admin_dir(admin_dir, wt_path, None)?;
    if wt_path.exists() || admin_dir.exists() {
        return Err("leftover_worktree_or_admin_dir".into());
    }
    Ok(())
}

fn pending_matches_admin(
    b: &PendingAdminBreadcrumb,
    common_dir: &Path,
    adm: &Path,
) -> bool {
    same_dir_path(Path::new(&b.common_git_dir), common_dir)
        && same_dir_path(Path::new(&b.admin_dir), adm)
}

fn adm_matches_wt_or_committed_partial(
    adm: &Path,
    wt_path: &Path,
    common_dir: &Path,
    pending: Option<&PendingAdminBreadcrumb>,
) -> bool {
    if admin_dir_matches_worktree(adm, wt_path) {
        return true;
    }
    inspect_plain_path(&adm.join("gitdir")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        && pending.is_some_and(|b| pending_matches_admin(b, common_dir, adm))
}

fn find_orphan_worktree_admin_dir(wt_path: &Path, repo_dir: &str) -> OrphanAdminLookup {
    let pending = load_pending_admin_breadcrumb(wt_path);
    let anchor = if !repo_dir.trim().is_empty() {
        abs_clean_path(repo_dir).to_string_lossy().into_owned()
    } else {
        wt_path
            .parent()
            .and_then(|p| rio::git_toplevel(&p.to_string_lossy(), false))
            .unwrap_or_default()
    };
    let mut repo_checked = false;
    if !anchor.is_empty() && Path::new(&anchor).is_dir() {
        let anchor_p = PathBuf::from(&anchor);
        let (rc_c, common_out, _) = rio::run_git(&anchor, &["rev-parse", "--git-common-dir"], 5.0);
        let cpath = common_out.trim();
        if rc_c == 0 && !cpath.is_empty() {
            let common_dir = resolve_path_against(&anchor_p, cpath);
            let worktrees_dir = common_dir.join("worktrees");
            match inspect_plain_path(&worktrees_dir) {
                Ok(PlainPathKind::Dir) => {
                    if let Ok(rd) = fs::read_dir(rio::win32_fs_path(&worktrees_dir).as_ref()) {
                        repo_checked = true;
                        for ent_res in rd {
                            let Ok(ent) = ent_res else {
                                continue;
                            };
                            let adm = worktrees_dir.join(ent.file_name());
                            if inspect_plain_path(&adm).ok() == Some(PlainPathKind::Dir)
                                && adm_matches_wt_or_committed_partial(
                                    &adm,
                                    wt_path,
                                    &common_dir,
                                    pending.as_ref(),
                                )
                            {
                                let confirmed_pending = pending
                                    .filter(|b| pending_matches_admin(b, &common_dir, &adm));
                                return OrphanAdminLookup::Found(Box::new(OrphanAdminFound {
                                    common_dir,
                                    admin_dir: adm,
                                    confirmed_pending,
                                }));
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    repo_checked = true;
                }
                _ => {}
            }
        }
    }
    if let Some(b) = pending {
        let common_p = abs_clean_path(&b.common_git_dir);
        let adm_p = abs_clean_path(&b.admin_dir);
        let expected_worktrees = common_p.join("worktrees");
        let under_worktrees = adm_p
            .parent()
            .is_some_and(|p| same_dir_path(p, &expected_worktrees));
        match inspect_plain_path(&adm_p) {
            Ok(PlainPathKind::Dir)
                if under_worktrees
                    && inspect_plain_path(&common_p).ok() == Some(PlainPathKind::Dir)
                    && adm_matches_wt_or_committed_partial(
                        &adm_p,
                        wt_path,
                        &common_p,
                        Some(&b),
                    ) =>
            {
                return OrphanAdminLookup::Found(Box::new(OrphanAdminFound {
                    common_dir: common_p,
                    admin_dir: adm_p,
                    confirmed_pending: Some(b),
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                remove_pending_admin_breadcrumb(wt_path);
                return OrphanAdminLookup::CheckedNone;
            }
            _ => {}
        }
    }
    if repo_checked {
        remove_pending_admin_breadcrumb(wt_path);
        OrphanAdminLookup::CheckedNone
    } else {
        OrphanAdminLookup::UncheckedNoRepo
    }
}

#[cfg(windows)]
fn attach_submodule_snapshots(out: &mut Value, snaps: &[SubmoduleSnapshotRecord]) {
    if snaps.is_empty() {
        return;
    }
    let arr: Vec<Value> = snaps
        .iter()
        .map(|s| {
            json!({
                "gitdir": s.gitdir_label,
                "backup_repo": s.backup_repo,
                "ref_prefix": s.ref_prefix,
                "head": s.head,
            })
        })
        .collect();
    if let Some(m) = out.as_object_mut() {
        m.insert("submodule_snapshots".to_string(), Value::Array(arr));
    }
}

fn attach_orphan_worktree_snapshot(out: &mut Value, rec: &OrphanWorktreeSnapshotRecord) {
    let mut obj = Map::new();
    obj.insert("ref_prefix".to_string(), Value::String(rec.ref_prefix.clone()));
    if let Some(ref h) = rec.head {
        obj.insert("head".to_string(), Value::String(h.clone()));
    }
    if let Some(ref sc) = rec.staged_commit {
        obj.insert("staged_commit".to_string(), Value::String(sc.clone()));
    }
    if let Some(ref cc) = rec.conflicts_commit {
        obj.insert("conflicts_commit".to_string(), Value::String(cc.clone()));
    }
    obj.insert("reflog_count".to_string(), json!(rec.reflog_count));
    obj.insert("pseudo_ref_count".to_string(), json!(rec.pseudo_ref_count));
    obj.insert("wt_ref_count".to_string(), json!(rec.wt_ref_count));
    if let Some(m) = out.as_object_mut() {
        m.insert("orphan_worktree_snapshot".to_string(), Value::Object(obj));
    }
}

fn is_nonzero_git_oid(s: &str) -> bool {
    crate::cwg_common::is_git_oid(s) && !s.bytes().all(|b| b == b'0')
}

fn batch_check_oid_presence<'a>(
    common_s: &str,
    oids: impl IntoIterator<Item = &'a str>,
    err_tag: &str,
) -> Result<Vec<bool>, String> {
    let mut batch_in = String::new();
    let mut count = 0usize;
    for oid in oids {
        batch_in.push_str(oid);
        batch_in.push('\n');
        count += 1;
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let (rc, raw, _) = rio::run_git_raw(
        "",
        &["-c", "core.longpaths=true", "--git-dir", common_s, "cat-file", "--batch-check"],
        SNAPSHOT_PROBE_TIMEOUT,
        Some(batch_in.as_bytes()),
        &[("LC_ALL", "C")],
    );
    if rc != 0 {
        return Err(err_tag.into());
    }
    let out = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = out.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.len() != count {
        return Err(err_tag.into());
    }
    Ok(lines.into_iter().map(|l| !l.ends_with(" missing")).collect())
}

fn insert_pseudo_oids(pseudo_map: &mut BTreeMap<String, String>, name: &str, mut oids: Vec<String>) {
    if oids.len() == 1 {
        pseudo_map.insert(name.to_string(), oids.remove(0));
    } else {
        for (idx, oid) in oids.into_iter().enumerate() {
            pseudo_map.insert(format!("{}-{}", name, idx), oid);
        }
    }
}

fn read_reftable_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let mut b = *buf.get(*pos).ok_or_else(err)?;
    *pos += 1;
    let mut val = u64::from(b & 0x7f);
    while (b & 0x80) != 0 {
        val = val.checked_add(1).ok_or_else(err)?;
        if (val & (!0u64 << 57)) != 0 {
            return Err(err());
        }
        b = *buf.get(*pos).ok_or_else(err)?;
        *pos += 1;
        val = (val << 7) + u64::from(b & 0x7f);
    }
    Ok(val)
}

fn skip_reftable_string(buf: &[u8], pos: &mut usize) -> Result<(), String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let raw_len = read_reftable_varint(buf, pos)?;
    let len = usize::try_from(raw_len).map_err(|_| err())?;
    let end = pos.checked_add(len).ok_or_else(err)?;
    if end > buf.len() {
        return Err(err());
    }
    *pos = end;
    Ok(())
}

fn read_be64(buf: &[u8]) -> Result<u64, String> {
    let arr: [u8; 8] = buf
        .try_into()
        .map_err(|_| "orphan_admin_reftable_unreadable".to_string())?;
    Ok(u64::from_be_bytes(arr))
}

fn parse_reftable_tables_list(bytes: &[u8]) -> Result<Vec<String>, String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(b"\n") || bytes.contains(&0) {
        return Err(err());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| err())?;
    let mut tables = Vec::new();
    for seg in text.split('\n') {
        if seg.is_empty() {
            continue;
        }
        if seg == "."
            || seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
            || seg.contains(':')
            || seg != seg.trim()
            || seg.chars().any(|c| c.is_control())
        {
            return Err(err());
        }
        tables.push(seg.to_string());
    }
    Ok(tables)
}

fn decode_reftable_log_block_records(
    recs: &[u8],
    hash_size: usize,
    live_logs: &mut BTreeMap<Vec<u8>, Option<(String, String)>>,
) -> Result<(), String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let mut pos = 0usize;
    let mut last_key: Vec<u8> = Vec::new();
    while pos < recs.len() {
        let prefix_len = usize::try_from(read_reftable_varint(recs, &mut pos)?).map_err(|_| err())?;
        let suffix_and_extra = read_reftable_varint(recs, &mut pos)?;
        let val_type = (suffix_and_extra & 0x7) as u8;
        let suffix_len = usize::try_from(suffix_and_extra >> 3).map_err(|_| err())?;
        if prefix_len > last_key.len() {
            return Err(err());
        }
        let key_end = pos.checked_add(suffix_len).ok_or_else(err)?;
        if key_end > recs.len() {
            return Err(err());
        }
        last_key.truncate(prefix_len);
        last_key.extend_from_slice(&recs[pos..key_end]);
        pos = key_end;
        if last_key.len() <= 9
            || last_key[last_key.len() - 9] != 0
            || last_key[..last_key.len() - 9].contains(&0)
        {
            return Err(err());
        }
        match val_type {
            0 => {
                live_logs.insert(last_key.clone(), None);
            }
            1 => {
                let hash_span = hash_size.checked_mul(2).ok_or_else(err)?;
                let hash_end = pos.checked_add(hash_span).ok_or_else(err)?;
                if hash_end > recs.len() {
                    return Err(err());
                }
                let old_hex = hex::encode(&recs[pos..pos + hash_size]);
                let new_hex = hex::encode(&recs[pos + hash_size..hash_end]);
                pos = hash_end;
                skip_reftable_string(recs, &mut pos)?;
                skip_reftable_string(recs, &mut pos)?;
                let _ = read_reftable_varint(recs, &mut pos)?;
                let tz_end = pos.checked_add(2).ok_or_else(err)?;
                if tz_end > recs.len() {
                    return Err(err());
                }
                pos = tz_end;
                skip_reftable_string(recs, &mut pos)?;
                live_logs.insert(last_key.clone(), Some((old_hex, new_hex)));
            }
            _ => return Err(err()),
        }
    }
    if pos != recs.len() {
        return Err(err());
    }
    Ok(())
}

fn inflate_reftable_log_block(src: &[u8], dst_len: usize) -> Result<(Vec<u8>, usize), String> {
    use flate2::{Decompress, FlushDecompress, Status};
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let mut out = vec![0u8; dst_len];
    let mut decomp = Decompress::new(true);
    loop {
        let in_before = usize::try_from(decomp.total_in()).map_err(|_| err())?;
        let out_before = usize::try_from(decomp.total_out()).map_err(|_| err())?;
        let status = decomp
            .decompress(&src[in_before..], &mut out[out_before..], FlushDecompress::Finish)
            .map_err(|_| err())?;
        let in_after = usize::try_from(decomp.total_in()).map_err(|_| err())?;
        let out_after = usize::try_from(decomp.total_out()).map_err(|_| err())?;
        match status {
            Status::StreamEnd => {
                if out_after != dst_len || in_after == 0 {
                    return Err(err());
                }
                return Ok((out, in_after));
            }
            Status::Ok => {
                if in_after == in_before && out_after == out_before {
                    return Err(err());
                }
            }
            Status::BufError => return Err(err()),
        }
    }
}

fn validate_reftable_log_index_section(
    data: &[u8],
    idx_start: usize,
    body_end: usize,
    log_index_pos: usize,
    table_block_size: usize,
    parsed_log_offsets: &BTreeSet<u64>,
) -> Result<(), String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let mut cur = idx_start;
    let mut idx_block_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut referenced_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut saw_log_index_pos = false;

    while cur < body_end {
        if cur.checked_add(6).is_none_or(|e| e > body_end) || data[cur] != b'i' {
            return Err(err());
        }
        if cur == log_index_pos {
            saw_log_index_pos = true;
        }
        let block_len = ((data[cur + 1] as usize) << 16)
            | ((data[cur + 2] as usize) << 8)
            | (data[cur + 3] as usize);
        let raw_end = cur.checked_add(block_len).ok_or_else(err)?;
        if block_len < 6 || raw_end > body_end {
            return Err(err());
        }
        let blk = &data[cur..raw_end];
        let restart_count = u16::from_be_bytes([blk[block_len - 2], blk[block_len - 1]]) as usize;
        let restart_bytes = restart_count
            .checked_mul(3)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(err)?;
        let recs_end_rel = block_len
            .checked_sub(restart_bytes)
            .filter(|&end_rel| end_rel >= 4)
            .ok_or_else(err)?;
        let recs = &blk[4..recs_end_rel];
        let mut pos = 0usize;
        let mut last_key: Vec<u8> = Vec::new();
        let mut count = 0usize;
        while pos < recs.len() {
            let prefix_len =
                usize::try_from(read_reftable_varint(recs, &mut pos)?).map_err(|_| err())?;
            let suffix_and_extra = read_reftable_varint(recs, &mut pos)?;
            if (suffix_and_extra & 0x7) != 0 {
                return Err(err());
            }
            let suffix_len = usize::try_from(suffix_and_extra >> 3).map_err(|_| err())?;
            if prefix_len > last_key.len() {
                return Err(err());
            }
            let key_end = pos.checked_add(suffix_len).ok_or_else(err)?;
            if key_end > recs.len() {
                return Err(err());
            }
            last_key.truncate(prefix_len);
            last_key.extend_from_slice(&recs[pos..key_end]);
            pos = key_end;
            if last_key.is_empty() {
                return Err(err());
            }
            let child_off = read_reftable_varint(recs, &mut pos)?;
            if !parsed_log_offsets.contains(&child_off) && !idx_block_offsets.contains(&child_off) {
                return Err(err());
            }
            referenced_offsets.insert(child_off);
            count += 1;
        }
        if pos != recs.len() || count == 0 {
            return Err(err());
        }
        idx_block_offsets.insert(cur as u64);

        cur = if raw_end == body_end
            || table_block_size == 0
            || block_len >= table_block_size
            || data[raw_end] != 0
        {
            raw_end
        } else {
            let padded_end = cur.checked_add(table_block_size).ok_or_else(err)?;
            if padded_end > body_end || !data[raw_end..padded_end].iter().all(|&b| b == 0) {
                return Err(err());
            }
            padded_end
        };
    }

    if !saw_log_index_pos || !parsed_log_offsets.is_subset(&referenced_offsets) {
        return Err(err());
    }
    Ok(())
}

fn validate_reftable_ref_only_table(
    data: &[u8],
    hdr_len: usize,
    body_end: usize,
    hash_size: usize,
    table_block_size: usize,
    (ref_index_pos, obj_pos, obj_index_pos): (usize, usize, usize),
) -> Result<(), String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    let mut cur = 0usize;
    let mut section = 0u8;
    let mut saw_ref_index = false;
    let mut saw_obj = false;
    let mut saw_obj_index = false;

    while cur < body_end {
        let block_hdr_off = if cur == 0 { hdr_len } else { 0 };
        let block_hdr_skip = block_hdr_off + 4;
        if cur.checked_add(block_hdr_skip + 2).is_none_or(|e| e > body_end) {
            return Err(err());
        }
        let btype = data[cur + block_hdr_off];
        match btype {
            b'r' if section == 0 => {}
            b'i' if (section == 0 || section == 1) && ref_index_pos > 0 => section = 1,
            b'o' if section <= 2 && obj_pos > 0 => section = 2,
            b'i' if (section == 2 || section == 3) && obj_index_pos > 0 => section = 3,
            _ => return Err(err()),
        }
        if ref_index_pos > 0 && cur == ref_index_pos {
            if section != 1 {
                return Err(err());
            }
            saw_ref_index = true;
        }
        if obj_pos > 0 && cur == obj_pos {
            if section != 2 {
                return Err(err());
            }
            saw_obj = true;
        }
        if obj_index_pos > 0 && cur == obj_index_pos {
            if section != 3 {
                return Err(err());
            }
            saw_obj_index = true;
        }

        let block_len = ((data[cur + block_hdr_off + 1] as usize) << 16)
            | ((data[cur + block_hdr_off + 2] as usize) << 8)
            | (data[cur + block_hdr_off + 3] as usize);
        let raw_end = cur.checked_add(block_len).ok_or_else(err)?;
        if block_len < block_hdr_skip + 2 || raw_end > body_end {
            return Err(err());
        }
        let blk = &data[cur..raw_end];
        let restart_count = u16::from_be_bytes([blk[block_len - 2], blk[block_len - 1]]) as usize;
        if restart_count < 1 {
            return Err(err());
        }
        let restart_bytes = restart_count
            .checked_mul(3)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(err)?;
        let recs_end_rel = block_len
            .checked_sub(restart_bytes)
            .filter(|&e| e >= block_hdr_skip)
            .ok_or_else(err)?;

        if cur == 0 {
            let first_restart = ((blk[recs_end_rel] as usize) << 16)
                | ((blk[recs_end_rel + 1] as usize) << 8)
                | (blk[recs_end_rel + 2] as usize);
            if first_restart != block_hdr_skip {
                return Err(err());
            }
            let recs = &blk[block_hdr_skip..recs_end_rel];
            let mut pos = 0usize;
            let mut last_key: Vec<u8> = Vec::new();
            let mut count = 0usize;
            while pos < recs.len() {
                let prefix_len =
                    usize::try_from(read_reftable_varint(recs, &mut pos)?).map_err(|_| err())?;
                let suffix_and_extra = read_reftable_varint(recs, &mut pos)?;
                let val_type = (suffix_and_extra & 0x7) as u8;
                let suffix_len = usize::try_from(suffix_and_extra >> 3).map_err(|_| err())?;
                if prefix_len > last_key.len() {
                    return Err(err());
                }
                let key_end = pos.checked_add(suffix_len).ok_or_else(err)?;
                if key_end > recs.len() {
                    return Err(err());
                }
                last_key.truncate(prefix_len);
                last_key.extend_from_slice(&recs[pos..key_end]);
                pos = key_end;
                if last_key.is_empty() {
                    return Err(err());
                }
                let _ = read_reftable_varint(recs, &mut pos)?;
                let val_span = match val_type {
                    0 => 0usize,
                    1 => hash_size,
                    2 => hash_size.checked_mul(2).ok_or_else(err)?,
                    3 => {
                        skip_reftable_string(recs, &mut pos)?;
                        0usize
                    }
                    _ => return Err(err()),
                };
                if val_span > 0 {
                    let val_end = pos.checked_add(val_span).ok_or_else(err)?;
                    if val_end > recs.len() {
                        return Err(err());
                    }
                    pos = val_end;
                }
                count += 1;
            }
            if pos != recs.len() || count == 0 {
                return Err(err());
            }
        }

        cur = if raw_end == body_end
            || table_block_size == 0
            || block_len >= table_block_size
            || data[raw_end] != 0
        {
            raw_end
        } else {
            let padded_end = cur.checked_add(table_block_size).ok_or_else(err)?;
            if padded_end > body_end || !data[raw_end..padded_end].iter().all(|&b| b == 0) {
                return Err(err());
            }
            padded_end
        };
    }

    if (ref_index_pos > 0 && !saw_ref_index)
        || (obj_pos > 0 && !saw_obj)
        || (obj_index_pos > 0 && !saw_obj_index)
    {
        return Err(err());
    }
    Ok(())
}

fn parse_reftable_table_logs(
    data: &[u8],
    expected_obj_fmt: &str,
    live_logs: &mut BTreeMap<Vec<u8>, Option<(String, String)>>,
) -> Result<(), String> {
    let err = || "orphan_admin_reftable_unreadable".to_string();
    if data.len() < 29 || &data[0..4] != b"REFT" {
        return Err(err());
    }
    let version = data[4];
    let (hdr_len, ftr_len) = match version {
        1 => (24usize, 68usize),
        2 => (28usize, 72usize),
        _ => return Err(err()),
    };
    if data.len() < hdr_len + ftr_len {
        return Err(err());
    }
    let body_end = data.len() - ftr_len;
    let header = &data[..hdr_len];
    let table_block_size =
        ((header[5] as usize) << 16) | ((header[6] as usize) << 8) | (header[7] as usize);
    let footer = &data[body_end..];
    if &footer[..hdr_len] != header {
        return Err(err());
    }
    let expected_crc = u32::from_be_bytes([
        footer[ftr_len - 4],
        footer[ftr_len - 3],
        footer[ftr_len - 2],
        footer[ftr_len - 1],
    ]);
    if crc32fast::hash(&footer[..ftr_len - 4]) != expected_crc {
        return Err(err());
    }
    let hash_size = if version == 1 {
        if expected_obj_fmt != "sha1" {
            return Err(err());
        }
        20usize
    } else {
        match &header[24..28] {
            b"sha1" => {
                if expected_obj_fmt != "sha1" {
                    return Err(err());
                }
                20usize
            }
            b"s256" => {
                if expected_obj_fmt != "sha256" {
                    return Err(err());
                }
                32usize
            }
            _ => return Err(err()),
        }
    };

    let ref_index_pos = read_be64(&footer[hdr_len..hdr_len + 8])?;
    let obj_pos_and_len = read_be64(&footer[hdr_len + 8..hdr_len + 16])?;
    let obj_pos = obj_pos_and_len >> 5;
    let obj_id_len = obj_pos_and_len & 0x1f;
    if obj_pos > 0 && obj_id_len == 0 {
        return Err(err());
    }
    let obj_index_pos = read_be64(&footer[hdr_len + 16..hdr_len + 24])?;
    let log_pos = read_be64(&footer[hdr_len + 24..hdr_len + 32])?;
    let log_index_pos = read_be64(&footer[hdr_len + 32..hdr_len + 40])?;

    if body_end == hdr_len {
        if ref_index_pos != 0
            || obj_pos != 0
            || obj_index_pos != 0
            || log_pos != 0
            || log_index_pos != 0
        {
            return Err(err());
        }
        return Ok(());
    }

    let first_block_typ = data[hdr_len];
    if !matches!(first_block_typ, b'r' | b'g') {
        return Err(err());
    }
    let mut offset = if first_block_typ == b'g' {
        if ref_index_pos != 0 || obj_pos != 0 || obj_index_pos != 0 || log_pos != 0 {
            return Err(err());
        }
        0usize
    } else if log_pos > 0 {
        let off = usize::try_from(log_pos).map_err(|_| err())?;
        if off < hdr_len || off >= body_end {
            return Err(err());
        }
        off
    } else {
        if log_index_pos != 0 {
            return Err(err());
        }
        let footer_pos = |raw_pos: u64| -> Result<usize, String> {
            if raw_pos == 0 {
                return Ok(0);
            }
            let p = usize::try_from(raw_pos).map_err(|_| err())?;
            if p < hdr_len || p >= body_end {
                return Err(err());
            }
            Ok(p)
        };
        return validate_reftable_ref_only_table(
            data,
            hdr_len,
            body_end,
            hash_size,
            table_block_size,
            (
                footer_pos(ref_index_pos)?,
                footer_pos(obj_pos)?,
                footer_pos(obj_index_pos)?,
            ),
        );
    };

    let log_index_pos_usize = if log_index_pos > 0 {
        let li = usize::try_from(log_index_pos).map_err(|_| err())?;
        if li < hdr_len || li >= body_end || li <= offset {
            return Err(err());
        }
        Some(li)
    } else {
        None
    };

    let mut parsed_log_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut validated_log_index = false;
    while offset < body_end {
        let block_hdr_off = if offset == 0 { hdr_len } else { 0 };
        let block_hdr_skip = block_hdr_off + 4;
        let hdr_end = offset.checked_add(block_hdr_skip).ok_or_else(err)?;
        if hdr_end > body_end {
            return Err(err());
        }
        let btype = data[offset + block_hdr_off];
        if !matches!(btype, b'r' | b'g' | b'o' | b'i') {
            return Err(err());
        }
        if btype != b'g' {
            if parsed_log_offsets.is_empty() || btype != b'i' {
                return Err(err());
            }
            let li = log_index_pos_usize.ok_or_else(err)?;
            validate_reftable_log_index_section(
                data,
                offset,
                body_end,
                li,
                table_block_size,
                &parsed_log_offsets,
            )?;
            validated_log_index = true;
            break;
        }
        parsed_log_offsets.insert(offset as u64);
        let uncompressed_block_size = ((data[offset + block_hdr_off + 1] as usize) << 16)
            | ((data[offset + block_hdr_off + 2] as usize) << 8)
            | (data[offset + block_hdr_off + 3] as usize);
        if uncompressed_block_size < block_hdr_skip + 2 {
            return Err(err());
        }
        let dst_len = uncompressed_block_size - block_hdr_skip;
        let (out, in_off) = inflate_reftable_log_block(&data[hdr_end..body_end], dst_len)?;
        let restart_count = u16::from_be_bytes([out[dst_len - 2], out[dst_len - 1]]) as usize;
        let restart_bytes = restart_count
            .checked_mul(3)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(err)?;
        if restart_bytes > dst_len {
            return Err(err());
        }
        decode_reftable_log_block_records(&out[..dst_len - restart_bytes], hash_size, live_logs)?;
        offset = hdr_end.checked_add(in_off).ok_or_else(err)?;
        if offset > body_end {
            return Err(err());
        }
    }
    if parsed_log_offsets.is_empty() || (log_index_pos_usize.is_some() && !validated_log_index) {
        return Err(err());
    }
    Ok(())
}

fn collect_reflog_file_oids(
    path: &Path,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    match inspect_plain_path(path) {
        Ok(PlainPathKind::File) => {
            let bytes = fs::read(rio::win32_fs_path(path).as_ref())
                .map_err(|_| "orphan_admin_reflog_unreadable".to_string())?;
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                for t in [parts.next(), parts.next()].into_iter().flatten() {
                    if is_nonzero_git_oid(t) && seen.insert(t.to_string()) {
                        out.push(t.to_string());
                    }
                }
            }
            Ok(())
        }
        Ok(_) => Err("orphan_admin_reflog_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("orphan_admin_reflog_unreadable".into()),
    }
}

fn collect_non_files_worktree_reflog_oids(
    adm: &Path,
    common_dir: &Path,
    common_s: &str,
    seen_reflog: &mut HashSet<String>,
    cand_reflog_oids: &mut Vec<String>,
) -> Result<(), String> {
    let adm_reftable = adm.join("reftable");
    let rt_files =
        collect_plain_subtree_files(&adm_reftable, "orphan_admin_reftable_unreadable")?;
    if rt_files.is_empty() {
        return Err("orphan_admin_reftable_unreadable".into());
    }

    let common_objects = common_dir.join("objects");
    if inspect_plain_path(&common_objects).ok() != Some(PlainPathKind::Dir) {
        return Err("orphan_admin_reflog_unreadable".into());
    }

    let (rc_ofmt, out_ofmt, _) = run_git_longpaths_probe(
        "",
        &["--git-dir", common_s, "rev-parse", "--show-object-format"],
    );
    let obj_fmt = out_ofmt.trim();
    if rc_ofmt != 0 || (obj_fmt != "sha1" && obj_fmt != "sha256") {
        return Err("orphan_admin_reflog_unreadable".into());
    }

    let (rc_rfmt, out_rfmt, _) = run_git_longpaths_probe(
        "",
        &["--git-dir", common_s, "rev-parse", "--show-ref-format"],
    );
    let ref_fmt = out_rfmt.trim();
    if rc_rfmt != 0 || ref_fmt != "reftable" {
        return Err("orphan_admin_reftable_unreadable".into());
    }

    let tables_list = adm_reftable.join("tables.list");
    if inspect_plain_path(&tables_list).ok() != Some(PlainPathKind::File) {
        return Err("orphan_admin_reftable_unreadable".into());
    }
    let list_bytes = fs::read(rio::win32_fs_path(&tables_list).as_ref())
        .map_err(|_| "orphan_admin_reftable_unreadable".to_string())?;
    let table_names = parse_reftable_tables_list(&list_bytes)?;
    let mut live_logs: BTreeMap<Vec<u8>, Option<(String, String)>> = BTreeMap::new();
    for name in table_names {
        let tpath = adm_reftable.join(&name);
        if inspect_plain_path(&tpath).ok() != Some(PlainPathKind::File) {
            return Err("orphan_admin_reftable_unreadable".into());
        }
        let bytes = fs::read(rio::win32_fs_path(&tpath).as_ref())
            .map_err(|_| "orphan_admin_reftable_unreadable".to_string())?;
        parse_reftable_table_logs(&bytes, obj_fmt, &mut live_logs)?;
    }
    for entry in live_logs.into_values().flatten() {
        for oid in [entry.0, entry.1] {
            if is_nonzero_git_oid(&oid) && seen_reflog.insert(oid.clone()) {
                cand_reflog_oids.push(oid);
            }
        }
    }
    Ok(())
}

fn read_plain_pseudo_ref_file(
    adm: &Path,
    common_s: &str,
    name: &str,
    pseudo_map: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let p = adm.join(name);
    match inspect_plain_path(&p) {
        Ok(PlainPathKind::File) => {}
        Ok(_) => return Err("orphan_admin_pseudoref_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("orphan_admin_pseudoref_unreadable".into()),
    }
    let raw = fs::read_to_string(rio::win32_fs_path(&p).as_ref())
        .map_err(|_| "orphan_admin_pseudoref_unreadable".to_string())?;
    let non_empty: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if name == "NOTES_MERGE_REF" && non_empty.len() == 1 {
        if let Some(sym_target) = non_empty[0].strip_prefix("ref:") {
            let sym_ref = sym_target.trim();
            if sym_ref.is_empty()
                || !sym_ref.starts_with("refs/")
                || sym_ref == "refs/heads/.invalid"
            {
                return Err("orphan_admin_pseudoref_unreadable".into());
            }
            let (rc_nref, out_nref, _) = run_git_longpaths_probe(
                "",
                &["--git-dir", common_s, "for-each-ref", "--format=%(objectname)", sym_ref],
            );
            if rc_nref != 0 {
                return Err("orphan_admin_pseudoref_unreadable".into());
            }
            let target_oid = out_nref.trim();
            if !target_oid.is_empty() {
                if !is_nonzero_git_oid(target_oid) {
                    return Err("orphan_admin_pseudoref_unreadable".into());
                }
                pseudo_map.insert(name.to_string(), target_oid.to_string());
            }
            return Ok(());
        }
    }
    let mut file_oids = Vec::new();
    for trimmed in non_empty {
        let tok = trimmed.split_whitespace().next().unwrap_or("");
        if !is_nonzero_git_oid(tok) {
            return Err("orphan_admin_pseudoref_unreadable".into());
        }
        file_oids.push(tok.to_string());
    }
    insert_pseudo_oids(pseudo_map, name, file_oids);
    Ok(())
}

fn collect_orphan_admin_pseudo_refs(
    adm: &Path,
    adm_prefix: &[&str],
    common_s: &str,
    adm_env: &[(&str, &str)],
    uses_non_files_refs: bool,
) -> Result<Vec<(String, String)>, String> {
    let mut pseudo_map: BTreeMap<String, String> = BTreeMap::new();
    if uses_non_files_refs {
        let (rc_fer, raw_fer, _) = run_git_with_prefix_raw(
            "",
            adm_prefix,
            &[
                "for-each-ref",
                "--include-root-refs",
                "--exclude=refs",
                "--format=%(objectname)\t%(symref)\t%(refname)",
            ],
            SNAPSHOT_PROBE_TIMEOUT,
            None,
            adm_env,
        );
        if rc_fer != 0 {
            return Err("orphan_admin_pseudoref_unreadable".into());
        }
        for raw_line in String::from_utf8_lossy(&raw_fer).lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            let (Some(oid_raw), Some(sym_raw), Some(ref_raw)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err("orphan_admin_pseudoref_unreadable".into());
            };
            let oid_t = oid_raw.trim();
            let sym_t = sym_raw.trim();
            let ref_t = ref_raw.trim();
            if ref_t == "HEAD" {
                continue;
            }
            if !ref_t.is_empty()
                && !ref_t.contains('/')
                && ref_t.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            {
                if oid_t.is_empty() && !sym_t.is_empty() {
                    continue;
                }
                if !is_nonzero_git_oid(oid_t) {
                    return Err("orphan_admin_pseudoref_unreadable".into());
                }
                pseudo_map.insert(ref_t.to_string(), oid_t.to_string());
            }
        }
    }
    // INVARIANT: `collect_orphan_admin_pseudo_ref_names` includes `FETCH_HEAD` for TOCTOU
    // fingerprinting, while strict verification here skips it so live `FETCH_HEAD` OIDs can be
    // preserved below without failing closed on stale/pruned fetch lines.
    for name in collect_orphan_admin_pseudo_ref_names(adm)? {
        if name == "FETCH_HEAD" || pseudo_map.contains_key(&name) {
            continue;
        }
        read_plain_pseudo_ref_file(adm, common_s, &name, &mut pseudo_map)?;
    }
    if !pseudo_map.is_empty() {
        let present = batch_check_oid_presence(
            common_s,
            pseudo_map.values().map(String::as_str),
            "orphan_admin_pseudoref_unreadable",
        )?;
        if present.into_iter().any(|ok| !ok) {
            return Err("orphan_admin_pseudoref_unreadable".into());
        }
    }

    let fetch_head_path = adm.join("FETCH_HEAD");
    match inspect_plain_path(&fetch_head_path) {
        Ok(PlainPathKind::File) => {
            let raw = fs::read_to_string(rio::win32_fs_path(&fetch_head_path).as_ref())
                .map_err(|_| "orphan_admin_pseudoref_unreadable".to_string())?;
            let mut seen_fetch = HashSet::new();
            let mut fetch_cands = Vec::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let tok = trimmed.split_whitespace().next().unwrap_or("");
                if !is_nonzero_git_oid(tok) {
                    return Err("orphan_admin_pseudoref_unreadable".into());
                }
                if seen_fetch.insert(tok.to_string()) {
                    fetch_cands.push(tok.to_string());
                }
            }
            if !fetch_cands.is_empty() {
                let present = batch_check_oid_presence(
                    common_s,
                    fetch_cands.iter().map(String::as_str),
                    "orphan_admin_pseudoref_unreadable",
                )?;
                let live_fetch: Vec<String> = fetch_cands
                    .into_iter()
                    .zip(present)
                    .filter_map(|(oid, ok)| ok.then_some(oid))
                    .collect();
                insert_pseudo_oids(&mut pseudo_map, "FETCH_HEAD", live_fetch);
            }
        }
        Ok(_) => return Err("orphan_admin_pseudoref_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("orphan_admin_pseudoref_unreadable".into()),
    }
    Ok(pseudo_map
        .into_iter()
        .map(|(k, v)| (format!("pseudo/{}", k), v))
        .collect())
}

fn preserve_orphan_admin_state(
    adm: &Path,
    wt_path: &Path,
    common_dir: &Path,
    snap_id: &str,
) -> Result<(Option<OrphanWorktreeSnapshotRecord>, AdminStateFingerprint), String> {
    let fp_before = capture_admin_state_fingerprint(adm)?;
    if fp_before.has_in_progress_op {
        return Err("orphan_admin_in_progress_op_refused".into());
    }
    match resolve_worktree_common_git_dir(adm, wt_path) {
        Ok(resolved) if same_dir_path(&resolved, common_dir) => {}
        Ok(_) => return Err("admin_commondir_mismatch".into()),
        Err(e) if e == "admin_commondir_missing" => {}
        Err(e) => return Err(e),
    }
    if inspect_plain_path(common_dir).ok() != Some(PlainPathKind::Dir)
        || path_is_within(common_dir, wt_path)
        || path_is_within(common_dir, adm)
    {
        return Err("admin_commondir_not_dir".into());
    }

    let adm_s = adm.to_string_lossy().into_owned();
    let common_s = common_dir.to_string_lossy().into_owned();
    let adm_prefix = [
        "-c",
        "core.longpaths=true",
        "--git-dir",
        adm_s.as_str(),
        "--work-tree",
        adm_s.as_str(),
    ];
    let adm_env = [("LC_ALL", "C"), ("GIT_COMMON_DIR", common_s.as_str())];
    let run_adm = |sub: &[&str]| -> (i32, String) {
        let (rc, raw, _) =
            run_git_with_prefix_raw("", &adm_prefix, sub, SNAPSHOT_PROBE_TIMEOUT, None, &adm_env);
        (rc, String::from_utf8_lossy(&raw).into_owned())
    };

    let uses_non_files_refs = uses_non_files_ref_storage(adm, common_dir)?;
    let (rc_h, out_h) = run_adm(&["rev-parse", "--verify", "-q", "HEAD"]);
    let head_oid: Option<String> = if rc_h == 0 && crate::cwg_common::is_git_oid(out_h.trim()) {
        let oid = out_h.trim().to_string();
        let commit_spec = format!("{}^{{commit}}", oid);
        let (rc_cat, _, _) =
            run_git_longpaths_probe("", &["--git-dir", &common_s, "cat-file", "-e", &commit_spec]);
        if rc_cat != 0 {
            return Err("orphan_admin_head_unreadable".into());
        }
        Some(oid)
    } else {
        let (rc_sym, out_sym) = run_adm(&["symbolic-ref", "-q", "HEAD"]);
        let sym_ref = out_sym.trim();
        if rc_sym != 0
            || sym_ref.is_empty()
            || !sym_ref.starts_with("refs/")
            || sym_ref == "refs/heads/.invalid"
        {
            return Err("orphan_admin_head_unreadable".into());
        }
        let (rc_ref, out_ref, _) = run_git_longpaths_probe(
            "",
            &["--git-dir", &common_s, "for-each-ref", "--format=%(objectname)", sym_ref],
        );
        if rc_ref == 0 && out_ref.trim().is_empty() {
            None
        } else {
            return Err("orphan_admin_head_unreadable".into());
        }
    };

    let mut seen_reflog: HashSet<String> = HashSet::new();
    if let Some(ref h) = head_oid {
        seen_reflog.insert(h.clone());
    }
    let mut cand_reflog_oids: Vec<String> = Vec::new();
    let logs_dir = adm.join("logs");
    match inspect_plain_path(&logs_dir) {
        Ok(PlainPathKind::Dir) => {
            collect_reflog_file_oids(&logs_dir.join("HEAD"), &mut seen_reflog, &mut cand_reflog_oids)?;
            for (_, full) in
                collect_plain_subtree_files(&logs_dir.join("refs"), "orphan_admin_reflog_unreadable")?
            {
                collect_reflog_file_oids(&full, &mut seen_reflog, &mut cand_reflog_oids)?;
            }
        }
        Ok(_) => return Err("orphan_admin_reflog_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("orphan_admin_reflog_unreadable".into()),
    }
    if uses_non_files_refs {
        collect_non_files_worktree_reflog_oids(
            adm,
            common_dir,
            &common_s,
            &mut seen_reflog,
            &mut cand_reflog_oids,
        )?;
    }
    let present_reflog = batch_check_oid_presence(
        &common_s,
        cand_reflog_oids.iter().map(String::as_str),
        "orphan_admin_reflog_unreadable",
    )?;
    let reflog_oids: Vec<String> = cand_reflog_oids
        .into_iter()
        .zip(present_reflog)
        .filter_map(|(oid, ok)| ok.then_some(oid))
        .collect();

    let pseudo_cands = collect_orphan_admin_pseudo_refs(
        adm,
        &adm_prefix,
        &common_s,
        &adm_env,
        uses_non_files_refs,
    )?;

    let (rc_wtr, out_wtr) = run_adm(&[
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/worktree",
        "refs/bisect",
        "refs/rewritten",
    ]);
    if rc_wtr != 0 {
        return Err("orphan_admin_wtrefs_unreadable".into());
    }
    let mut wt_ref_cands: Vec<(String, String)> = Vec::new();
    for line in out_wtr.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Some((oid, refname)) = t.split_once(' ') else {
            return Err("orphan_admin_wtrefs_unreadable".into());
        };
        let oid_t = oid.trim();
        let ref_t = refname.trim();
        if !is_nonzero_git_oid(oid_t) || ref_t.is_empty() {
            return Err("orphan_admin_wtrefs_unreadable".into());
        }
        wt_ref_cands.push((format!("wtref/{}", ref_t), oid_t.to_string()));
    }

    let mut staged_commit: Option<String> = None;
    let mut conflicts_commit: Option<String> = None;
    let idx_path = adm.join("index");
    match inspect_plain_path(&idx_path) {
        Ok(PlainPathKind::File) => {
            let tmp_dir = env::temp_dir().join(format!(
                "cwg-oidx-{}-{}",
                std::process::id(),
                CONFLICT_IDX_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&tmp_dir)
                .map_err(|_| "orphan_admin_index_preserve_failed".to_string())?;
            let _tmp_guard = TempDirGuard(tmp_dir.clone());
            let tmp_idx = tmp_dir.join("index");
            fs::copy(rio::win32_fs_path(&idx_path).as_ref(), &tmp_idx)
                .map_err(|_| "orphan_admin_index_preserve_failed".to_string())?;
            let tmp_idx_s = tmp_idx.to_string_lossy().into_owned();
            let idx_env = [
                ("GIT_INDEX_FILE", tmp_idx_s.as_str()),
                ("GIT_COMMON_DIR", common_s.as_str()),
                ("LC_ALL", "C"),
            ];
            let common_prefix = ["-c", "core.longpaths=true", "--git-dir", &common_s];
            let commit_with_head_parent = |tree_oid: &str, msg: &str| -> Result<String, String> {
                let mut sub = vec!["commit-tree", tree_oid];
                if let Some(ref h) = head_oid {
                    sub.push("-p");
                    sub.push(h.as_str());
                }
                sub.push("-m");
                sub.push(msg);
                let (rc_ct, out_ct, _) = run_git_with_prefix_raw(
                    "",
                    &common_prefix,
                    &sub,
                    SNAPSHOT_PROBE_TIMEOUT,
                    None,
                    &[("LC_ALL", "C")],
                );
                let oid = String::from_utf8_lossy(&out_ct).trim().to_string();
                if rc_ct != 0 || !crate::cwg_common::is_git_oid(&oid) {
                    return Err("orphan_admin_index_preserve_failed".into());
                }
                Ok(oid)
            };

            let (rc_u, out_u, _) = run_git_with_prefix_raw(
                "",
                &adm_prefix,
                &["ls-files", "-u", "-z"],
                SNAPSHOT_PROBE_TIMEOUT,
                None,
                &idx_env,
            );
            if rc_u != 0 {
                return Err("orphan_admin_index_preserve_failed".into());
            }
            if out_u.is_empty() {
                let (rc_wt, out_wt, _) = run_git_with_prefix_raw(
                    "",
                    &adm_prefix,
                    &["write-tree"],
                    SNAPSHOT_PROBE_TIMEOUT,
                    None,
                    &idx_env,
                );
                let idx_tree = String::from_utf8_lossy(&out_wt).trim().to_string();
                if rc_wt != 0 || !crate::cwg_common::is_git_oid(&idx_tree) {
                    return Err("orphan_admin_index_preserve_failed".into());
                }
                let staged_differs = if let Some(ref h) = head_oid {
                    let ht_ref = format!("{}^{{tree}}", h);
                    let (rc_ht, out_ht, _) = run_git_longpaths_probe(
                        "",
                        &["--git-dir", &common_s, "rev-parse", "--verify", "-q", &ht_ref],
                    );
                    if rc_ht != 0 {
                        return Err("orphan_admin_index_preserve_failed".into());
                    }
                    idx_tree != out_ht.trim()
                } else {
                    let (rc_ls, out_ls, _) = run_git_with_prefix_raw(
                        "",
                        &adm_prefix,
                        &["ls-files", "--cached", "-z"],
                        SNAPSHOT_PROBE_TIMEOUT,
                        None,
                        &idx_env,
                    );
                    if rc_ls != 0 {
                        return Err("orphan_admin_index_preserve_failed".into());
                    }
                    !out_ls.is_empty()
                };
                if staged_differs {
                    staged_commit = Some(commit_with_head_parent(
                        &idx_tree,
                        "orphan worktree staged index snapshot",
                    )?);
                }
            } else {
                let (staged_tree, conflicts_tree) = capture_conflicted_index_trees_for_index(
                    "",
                    &adm_prefix,
                    &tmp_idx,
                    &[("GIT_COMMON_DIR", common_s.as_str())],
                )
                .map_err(|_| "orphan_admin_index_preserve_failed".to_string())?;
                staged_commit = Some(commit_with_head_parent(
                    &staged_tree,
                    "orphan worktree staged index snapshot",
                )?);
                conflicts_commit = Some(commit_with_head_parent(
                    &conflicts_tree,
                    "orphan worktree conflict stages snapshot",
                )?);
            }
        }
        Ok(_) => return Err("orphan_admin_index_unreadable".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("orphan_admin_index_unreadable".into()),
    }

    let mut created_refs: Vec<(String, String)> = Vec::new();
    if let Some(ref h) = head_oid {
        created_refs.push(("HEAD".to_string(), h.clone()));
    }
    if let Some(ref sc) = staged_commit {
        created_refs.push(("staged".to_string(), sc.clone()));
    }
    if let Some(ref cc) = conflicts_commit {
        created_refs.push(("conflicts".to_string(), cc.clone()));
    }
    for (ps_name, ps_oid) in &pseudo_cands {
        created_refs.push((ps_name.clone(), ps_oid.clone()));
    }
    for (wt_name, wt_oid) in &wt_ref_cands {
        created_refs.push((wt_name.clone(), wt_oid.clone()));
    }
    for (i, roid) in reflog_oids.iter().enumerate() {
        created_refs.push((format!("reflog/{}", i), roid.clone()));
    }
    if created_refs.is_empty() {
        return Ok((None, fp_before));
    }

    let safe_snap = rio::safe_key(snap_id, "orphan");
    let mut ref_prefix = String::new();
    let mut created = false;
    for attempt in 0..16u32 {
        let cand = if attempt == 0 {
            format!("refs/wip/orphan-{}", safe_snap)
        } else {
            format!("refs/wip/orphan-{}-r{}", safe_snap, attempt)
        };
        let check_ns = format!("{}/", cand);
        let (rc_ex, out_ex, _) = run_git_longpaths_probe(
            "",
            &["--git-dir", &common_s, "for-each-ref", "--format=%(refname)", &check_ns],
        );
        if rc_ex != 0 {
            return Err("orphan_admin_snapshot_updateref_failed".into());
        }
        if !out_ex.trim().is_empty() {
            continue;
        }
        let mut ref_payload = String::new();
        for (suffix, oid) in &created_refs {
            ref_payload.push_str(&format!("create {}/{} {}\n", cand, suffix, oid));
        }
        let (rc_upd, _, _) = rio::run_git_raw(
            "",
            &["-c", "core.longpaths=true", "--git-dir", &common_s, "update-ref", "--stdin"],
            SNAPSHOT_PROBE_TIMEOUT,
            Some(ref_payload.as_bytes()),
            &[("LC_ALL", "C")],
        );
        if rc_upd == 0 {
            ref_prefix = cand;
            created = true;
            break;
        }
        let (rc_post, out_post, _) = run_git_longpaths_probe(
            "",
            &["--git-dir", &common_s, "for-each-ref", "--format=%(refname)", &check_ns],
        );
        if rc_post == 0 && !out_post.trim().is_empty() {
            continue;
        }
        return Err("orphan_admin_snapshot_updateref_failed".into());
    }
    if !created {
        return Err("orphan_admin_snapshot_ref_collision".into());
    }

    let verify_ns = format!("{}/", ref_prefix);
    let (rc_vf, out_vf, _) = run_git_longpaths_probe(
        "",
        &[
            "--git-dir",
            &common_s,
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            &verify_ns,
        ],
    );
    if rc_vf != 0 {
        return Err("orphan_admin_snapshot_verify_failed".into());
    }
    let mut got_refs: HashMap<String, String> = HashMap::new();
    for line in out_vf.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Some((rname, roid)) = t.split_once(' ') else {
            return Err("orphan_admin_snapshot_verify_failed".into());
        };
        got_refs.insert(rname.trim().to_string(), roid.trim().to_string());
    }
    if got_refs.len() != created_refs.len()
        || created_refs
            .iter()
            .any(|(sfx, oid)| got_refs.get(&format!("{}/{}", ref_prefix, sfx)) != Some(oid))
    {
        return Err("orphan_admin_snapshot_verify_failed".into());
    }

    let mut unique_oids: BTreeSet<&str> = BTreeSet::new();
    for (_, oid) in &created_refs {
        unique_oids.insert(oid.as_str());
    }
    let present = batch_check_oid_presence(
        &common_s,
        unique_oids.iter().copied(),
        "orphan_admin_snapshot_verify_failed",
    )?;
    if present.into_iter().any(|ok| !ok) {
        return Err("orphan_admin_snapshot_verify_failed".into());
    }

    Ok((
        Some(OrphanWorktreeSnapshotRecord {
            ref_prefix,
            head: head_oid,
            staged_commit,
            conflicts_commit,
            reflog_count: reflog_oids.len(),
            pseudo_ref_count: pseudo_cands.len(),
            wt_ref_count: wt_ref_cands.len(),
        }),
        fp_before,
    ))
}

fn delete_orphan_admin_dir_files(adm: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        remove_plain_git_meta_dir(adm, GitMetaDirKind::WorktreeAdminDir)
    }
    #[cfg(not(windows))]
    {
        fs::remove_dir_all(adm).map_err(|e| e.to_string())
    }
}

fn cleanup_orphan_admin_dir(
    adm: &Path,
    wt_path: &Path,
    common_dir: &Path,
    snapshot_dirty: bool,
    confirmed_pending: Option<&PendingAdminBreadcrumb>,
) -> Result<OrphanAdminCleanupResult, Box<(String, OrphanAdminCleanupResult)>> {
    let gitdir_missing = inspect_plain_path(&adm.join("gitdir"))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if gitdir_missing {
        if confirmed_pending.is_some_and(|b| b.adm_deletion_committed)
            || (verify_only_empty_plain_subdirs(adm).is_ok() && confirmed_pending.is_some())
        {
            verify_only_empty_plain_subdirs(adm)
                .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
            delete_orphan_admin_dir_files(adm)
                .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
            if adm.exists() {
                return Err(Box::new((
                    "admin_dir_remains".into(),
                    OrphanAdminCleanupResult::default(),
                )));
            }
            return Ok(OrphanAdminCleanupResult::default());
        }
        if !(snapshot_dirty
            && inspect_plain_path(&adm.join("HEAD")).ok() == Some(PlainPathKind::File))
        {
            return Err(Box::new((
                "orphan_partial_admin_unverified_leftovers".into(),
                OrphanAdminCleanupResult::default(),
            )));
        }
    }
    if !snapshot_dirty {
        #[cfg(windows)]
        {
            let mut mod_gds = Vec::new();
            collect_nested_module_gitdirs(adm, &mut mod_gds)
                .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
            if !mod_gds.is_empty() {
                return Err(Box::new((
                    "worktree_contains_submodules_refused".into(),
                    OrphanAdminCleanupResult::default(),
                )));
            }
        }
        #[cfg(not(windows))]
        {
            if adm.join("modules").exists() {
                return Err(Box::new((
                    "worktree_contains_submodules_refused".into(),
                    OrphanAdminCleanupResult::default(),
                )));
            }
        }
        let adm_fp = capture_admin_state_fingerprint(adm)
            .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
        if adm_fp.has_in_progress_op {
            return Err(Box::new((
                "orphan_admin_in_progress_op_refused".into(),
                OrphanAdminCleanupResult::default(),
            )));
        }
        let Some(pending) = confirmed_pending else {
            return Err(Box::new((
                "orphan_worktree_unpreserved_refused".into(),
                OrphanAdminCleanupResult::default(),
            )));
        };
        if pending.snapshot_dirty || !pending.matches_fingerprint(&adm_fp) {
            return Err(Box::new((
                "orphan_worktree_unpreserved_refused".into(),
                OrphanAdminCleanupResult::default(),
            )));
        }
        let adm_fp_now = capture_admin_state_fingerprint(adm)
            .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
        if adm_fp_now != adm_fp {
            return Err(Box::new((
                "orphan_admin_changed_during_removal".into(),
                OrphanAdminCleanupResult::default(),
            )));
        }
        save_pending_admin_breadcrumb(wt_path, adm, common_dir, snapshot_dirty, &adm_fp, true);
        delete_orphan_admin_dir_files(adm)
            .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;
        if adm.exists() {
            return Err(Box::new((
                "admin_dir_remains".into(),
                OrphanAdminCleanupResult::default(),
            )));
        }
        return Ok(OrphanAdminCleanupResult::default());
    }

    let snap_id = make_unique_snap_id(wt_path);
    let (orphan_snapshot, fp_before) = preserve_orphan_admin_state(adm, wt_path, common_dir, &snap_id)
        .map_err(|e| Box::new((e, OrphanAdminCleanupResult::default())))?;

    #[cfg(windows)]
    let submodule_snapshots = {
        let mut mod_gds = Vec::new();
        collect_nested_module_gitdirs(adm, &mut mod_gds).map_err(|e| {
            Box::new((
                e,
                OrphanAdminCleanupResult {
                    orphan_snapshot: orphan_snapshot.clone(),
                    submodule_snapshots: Vec::new(),
                },
            ))
        })?;
        let mut state = SubmoduleBackupState {
            wt_path,
            admin_dir: adm,
            common_git_dir: common_dir,
            snap_id,
            preserved_gitdirs: HashMap::new(),
            snapshots: Vec::new(),
        };
        if let Err(e) = preserve_gitdirs_and_nested(&mut state, &mod_gds) {
            return Err(Box::new((
                e,
                OrphanAdminCleanupResult {
                    orphan_snapshot,
                    submodule_snapshots: state.snapshots,
                },
            )));
        }
        if let Err(e) = verify_preserved_container_unchanged(adm, false, &state) {
            return Err(Box::new((
                e,
                OrphanAdminCleanupResult {
                    orphan_snapshot,
                    submodule_snapshots: state.snapshots,
                },
            )));
        }
        state.snapshots
    };

    #[cfg(not(windows))]
    if adm.join("modules").exists() {
        return Err(Box::new((
            "worktree_contains_submodules_refused".into(),
            OrphanAdminCleanupResult {
                orphan_snapshot,
            },
        )));
    }

    let partial_result = || OrphanAdminCleanupResult {
        orphan_snapshot: orphan_snapshot.clone(),
        #[cfg(windows)]
        submodule_snapshots: submodule_snapshots.clone(),
    };
    let fp_after =
        capture_admin_state_fingerprint(adm).map_err(|e| Box::new((e, partial_result())))?;
    if fp_after != fp_before {
        return Err(Box::new((
            "orphan_admin_changed_during_removal".into(),
            partial_result(),
        )));
    }
    save_pending_admin_breadcrumb(wt_path, adm, common_dir, snapshot_dirty, &fp_before, true);
    delete_orphan_admin_dir_files(adm).map_err(|e| Box::new((e, partial_result())))?;
    if adm.exists() {
        return Err(Box::new(("admin_dir_remains".into(), partial_result())));
    }
    Ok(OrphanAdminCleanupResult {
        orphan_snapshot,
        #[cfg(windows)]
        submodule_snapshots,
    })
}

pub fn safe_remove_worktree(worktree_dir: &str, repo_dir: &str, snapshot_dirty: bool) -> Value {
    let wt_path = abs_clean_path(worktree_dir);
    let wt = wt_path.to_string_lossy().into_owned();
    let wt_norm = rio::normalize_path(&wt);
    if !wt_path.exists() {
        match find_orphan_worktree_admin_dir(&wt_path, repo_dir) {
            OrphanAdminLookup::Found(found) => {
                let OrphanAdminFound {
                    common_dir,
                    admin_dir: adm,
                    confirmed_pending,
                } = *found;
                if adm.join("locked").exists() {
                    return json!({
                        "ok": false,
                        "error": "worktree_locked",
                        "worktree": wt_norm,
                        "worktree_removed": true,
                        "admin_dir_checked": true,
                    });
                }
                match cleanup_orphan_admin_dir(
                    &adm,
                    &wt_path,
                    &common_dir,
                    snapshot_dirty,
                    confirmed_pending.as_ref(),
                ) {
                    Ok(res) => {
                        remove_pending_admin_breadcrumb(&wt_path);
                        let mut out = json!({
                            "ok": true,
                            "already_absent": true,
                            "admin_dir_cleaned": true,
                            "admin_dir_checked": true,
                            "worktree": wt_norm,
                        });
                        if let Some(ref orph) = res.orphan_snapshot {
                            attach_orphan_worktree_snapshot(&mut out, orph);
                        }
                        #[cfg(windows)]
                        attach_submodule_snapshots(&mut out, &res.submodule_snapshots);
                        return out;
                    }
                    Err(err_box) => {
                        let (e, res) = *err_box;
                        if !adm.exists() {
                            remove_pending_admin_breadcrumb(&wt_path);
                        }
                        let mut out = json!({
                            "ok": false,
                            "error": format!("orphan_admin_dir_cleanup_failed:{}", truncate_chars(&e, 160)),
                            "worktree": wt_norm,
                            "worktree_removed": true,
                            "admin_dir_checked": true,
                        });
                        if let Some(ref orph) = res.orphan_snapshot {
                            attach_orphan_worktree_snapshot(&mut out, orph);
                        }
                        #[cfg(windows)]
                        attach_submodule_snapshots(&mut out, &res.submodule_snapshots);
                        return out;
                    }
                }
            }
            OrphanAdminLookup::CheckedNone => {
                return json!({
                    "ok": true,
                    "already_absent": true,
                    "admin_dir_checked": true,
                    "worktree": wt_norm,
                });
            }
            OrphanAdminLookup::UncheckedNoRepo => {
                return json!({
                    "ok": true,
                    "already_absent": true,
                    "admin_dir_checked": false,
                    "warning": "parent_repo_unresolved_pass_repo_to_verify_orphan_admin_dir",
                    "worktree": wt_norm,
                });
            }
        }
    }
    let has_dot_git =
        fs::symlink_metadata(rio::win32_fs_path(&wt_path.join(".git")).as_ref()).is_ok();
    let (rc_top, out_top, err_top) =
        rio::run_git(&wt, &["rev-parse", "--show-toplevel"], SNAPSHOT_PROBE_TIMEOUT);
    if rc_top == 0 && !out_top.trim().is_empty() {
        let top_path = rio::resolve_abs_path(Path::new(out_top.trim()));
        if !same_dir_path(&top_path, &wt_path) {
            return json!({
                "ok": false,
                "error": format!(
                    "not_a_git_worktree_root:resolved_git_toplevel_differs:{}",
                    rio::normalize_path(&top_path.to_string_lossy())
                ),
                "worktree": wt_norm,
            });
        }
        if !has_dot_git {
            return json!({
                "ok": false,
                "error": "not_a_git_worktree_root:missing_dot_git",
                "worktree": wt_norm,
            });
        }
    } else {
        let detail = if err_top.trim().is_empty() {
            format!("not_a_git_repository_exit_{}", rc_top)
        } else {
            truncate_chars(err_top.trim(), 160).to_string()
        };
        return json!({
            "ok": false,
            "error": format!("git_status_failed:{}", detail),
            "worktree": wt_norm,
        });
    }

    let pending = match pending_files(&wt) {
        Ok(v) => v,
        Err(err_s) => {
            return json!({
                "ok": false,
                "error": format!("git_status_failed:{}", truncate_chars(&err_s, 160)),
                "worktree": wt_norm,
            });
        }
    };
    let is_dirty = !pending.is_empty();

    let mut snap_info: Option<Value> = None;
    if is_dirty {
        if !snapshot_dirty {
            return json!({
                "ok": false,
                "error": "worktree_dirty_refused",
                "worktree": wt_norm,
            });
        }
        let lbl = wt_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("auto");
        let snap = snapshot_dirty_worktree(&wt, lbl);
        if snap.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let err_s = snap.get("error").and_then(|v| v.as_str()).unwrap_or("");
            return json!({
                "ok": false,
                "error": format!("dirty_snapshot_failed:{}", err_s),
                "worktree": wt_norm,
            });
        }
        snap_info = Some(snap);
    } else if snapshot_dirty {
        if let Some(res) = snapshot_for_removal(&wt, None, None) {
            if let Some(err_s) = res.get("error").and_then(|v| v.as_str()) {
                return json!({
                    "ok": false,
                    "error": format!("clean_ahead_snapshot_failed:{}", err_s),
                    "worktree": wt_norm,
                });
            }
            snap_info = Some(res);
        }
    }

    let unlocked_admin_dir = unlocked_linked_worktree_admin_dir(&wt_path);
    #[cfg(windows)]
    let index_sha_before = if let Some(ref adm) = unlocked_admin_dir {
        worktree_index_sha256(adm)
    } else {
        Ok(None)
    };

    // SAFETY: Unlink directory links/junctions BEFORE `git worktree remove` touches the tree.
    let (unlinked, link_errors) = unlink_directory_links(&wt);
    if !link_errors.is_empty() {
        return json!({
            "ok": false,
            "error": "junction_unlink_failed",
            "details": link_errors,
            "worktree": wt_norm,
        });
    }

    let mut anchor = if !repo_dir.trim().is_empty() {
        abs_clean_path(repo_dir).to_string_lossy().into_owned()
    } else {
        wt_path
            .parent()
            .and_then(|p| rio::git_toplevel(&p.to_string_lossy(), false))
            .unwrap_or_default()
    };

    if anchor.is_empty() {
        let (rc_c, common_out, _) = rio::run_git(&wt, &["rev-parse", "--git-common-dir"], 3.0);
        let cpath = common_out.trim();
        if rc_c == 0 && !cpath.is_empty() {
            let cabs = if Path::new(cpath).is_absolute() {
                abs_clean_path(cpath)
            } else {
                abs_clean_path(&wt_path.join(cpath).to_string_lossy())
            };
            if cabs.file_name().and_then(|s| s.to_str()) == Some(".git") {
                if let Some(parent) = cabs.parent() {
                    anchor = parent.to_string_lossy().into_owned();
                }
            } else {
                anchor = cabs.to_string_lossy().into_owned();
            }
        }
    }

    if anchor.is_empty() || !Path::new(&anchor).is_dir() {
        return json!({"ok": false, "error": "cannot_resolve_parent_repo"});
    }

    if let Some(ref adm) = unlocked_admin_dir {
        if let (Ok(common_dir), Ok(adm_fp)) = (
            resolve_worktree_common_git_dir(adm, &wt_path),
            capture_admin_state_fingerprint(adm),
        ) {
            save_pending_admin_breadcrumb(&wt_path, adm, &common_dir, snapshot_dirty, &adm_fp, false);
        }
    }
    let _pending_guard = PendingBreadcrumbGuard {
        wt_path: &wt_path,
        admin_dir: unlocked_admin_dir.as_deref(),
    };

    let wt_head_before = rio::git_head_oid(&wt);
    #[cfg(windows)]
    let mut rm_args: Vec<&str> = vec!["-c", "core.longpaths=true", "worktree", "remove"];
    #[cfg(not(windows))]
    let mut rm_args: Vec<&str> = vec!["worktree", "remove"];
    if is_dirty && snap_info.is_some() {
        rm_args.push("--force");
    }
    rm_args.push(&wt);

    #[cfg(windows)]
    let preserved_commit = snap_info
        .as_ref()
        .and_then(|v| v.get("commit").or_else(|| v.get("head")))
        .and_then(|v| v.as_str())
        .filter(|s| crate::cwg_common::is_git_oid(s))
        .map(str::to_string)
        .unwrap_or_else(|| {
            if !is_dirty && crate::cwg_common::is_git_oid(&wt_head_before) {
                wt_head_before.clone()
            } else {
                String::new()
            }
        });
    #[cfg(windows)]
    let preloaded_blobs = if unlocked_admin_dir.is_some() && !preserved_commit.is_empty() {
        load_preserved_tree_blobs(&anchor, &preserved_commit)
    } else {
        None
    };

    let mut rc_rm = -1;
    let mut err_rm = String::new();
    let mut explicit_error: Option<String> = None;
    #[cfg(windows)]
    let mut submod_snapshots: Vec<SubmoduleSnapshotRecord> = Vec::new();

    #[cfg(windows)]
    let handled_dirty_windows = if is_dirty && snap_info.is_some() {
        if let Some(ref admin_dir) = unlocked_admin_dir {
            match &index_sha_before {
                Err(e) => {
                    explicit_error = Some(format!(
                        "dirty_worktree_verification_failed:{}",
                        truncate_chars(e, 160)
                    ));
                }
                Ok(exp_sha) => {
                    if let Some(ref blobs) = preloaded_blobs {
                        match remove_verified_dirty_worktree_windows(
                            &wt,
                            &wt_path,
                            admin_dir,
                            blobs,
                            exp_sha,
                        ) {
                            Ok(snaps) => {
                                submod_snapshots = snaps;
                                rc_rm = 0;
                            }
                            Err((e, snaps)) => {
                                submod_snapshots = snaps;
                                explicit_error = Some(format!(
                                    "dirty_worktree_verification_failed:{}",
                                    truncate_chars(&e, 160)
                                ));
                            }
                        }
                    } else {
                        explicit_error = Some("preserved_snapshot_unreadable".to_string());
                    }
                }
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    #[cfg(not(windows))]
    let handled_dirty_windows = false;

    if !handled_dirty_windows {
        let (rc0, _, err0) =
            rio::run_git_env(&anchor, &rm_args, WORKTREE_REMOVE_TIMEOUT_SECS, &[("LC_ALL", "C")]);
        rc_rm = rc0;
        err_rm = err0;
        #[cfg(windows)]
        if rc_rm != 0
            && rc_rm != 124
            && wt_path.exists()
            && is_physical_delete_failure(&err_rm, &wt_path)
        {
            if let (Some(ref admin_dir), Some(ref preserved_blobs)) =
                (&unlocked_admin_dir, &preloaded_blobs)
            {
                if remove_preserved_leftover_after_clean_delete(
                    &anchor,
                    &wt_path,
                    admin_dir,
                    &rm_args,
                    preserved_blobs,
                )
                .is_ok()
                {
                    rc_rm = 0;
                    err_rm.clear();
                }
            }
        }
        if rc_rm != 0 && !wt_path.exists() {
            if let Some(ref adm) = unlocked_admin_dir {
                if adm.exists()
                    && inspect_plain_path(&adm.join("gitdir"))
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    && verify_only_empty_plain_subdirs(adm).is_ok()
                {
                    mark_pending_admin_deletion_committed(&wt_path, adm);
                }
            }
        }
    }

    let wt_removed = !wt_path.exists();
    let snap_val = snap_info.unwrap_or(Value::Null);
    if let Some(err_str) = explicit_error {
        let mut out = json!({
            "ok": false,
            "error": err_str,
            "worktree": wt_norm,
            "worktree_removed": wt_removed,
            "clean_worktree": !is_dirty,
            "head": wt_head_before,
            "snapshot": snap_val,
            "unlinked_links": unlinked,
        });
        #[cfg(windows)]
        attach_submodule_snapshots(&mut out, &submod_snapshots);
        return out;
    }
    if rc_rm != 0 {
        return json!({
            "ok": false,
            "error": format!("git_worktree_remove_failed:{}", truncate_chars(err_rm.trim(), 200)),
            "worktree": wt_norm,
            "worktree_removed": wt_removed,
            "clean_worktree": !is_dirty,
            "head": wt_head_before,
            "snapshot": snap_val,
            "unlinked_links": unlinked,
        });
    }

    let mut out = json!({
        "ok": true,
        "worktree": wt_norm,
        "worktree_removed": wt_removed,
        "clean_worktree": !is_dirty,
        "head": wt_head_before,
        "unlinked_links": unlinked,
        "snapshot": snap_val,
    });
    #[cfg(windows)]
    attach_submodule_snapshots(&mut out, &submod_snapshots);
    out
}

pub fn list_worktrees(root: &str) -> (i32, Vec<Map<String, Value>>, String) {
    let (rc, out, err) = rio::run_git(root, &["worktree", "list", "--porcelain"], 6.0);
    if rc != 0 {
        return (rc, Vec::new(), err);
    }
    let mut trees: Vec<Map<String, Value>> = Vec::new();
    let mut cur: Map<String, Value> = Map::new();
    for line in out.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if cur
                .get("worktree")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                trees.push(cur);
            }
            cur = Map::new();
            continue;
        }
        if let Some(rest) = line.strip_prefix("worktree ") {
            let norm = rio::normalize_path(rest.trim());
            cur.insert("worktree".to_string(), Value::String(norm.clone()));
            cur.insert("path".to_string(), Value::String(norm));
        } else if let Some(rest) = line.strip_prefix("HEAD ") {
            cur.insert("head".to_string(), Value::String(rest.trim().to_string()));
        } else if let Some(rest) = line.strip_prefix("branch ") {
            cur.insert("branch".to_string(), Value::String(rest.trim().to_string()));
        } else if line == "detached" {
            cur.insert("detached".to_string(), Value::Bool(true));
        } else if line == "bare" {
            cur.insert("bare".to_string(), Value::Bool(true));
        }
    }
    (0, trees, String::new())
}

pub fn audit_worktrees(cwd: &str) -> Value {
    let eff_cwd = if cwd.trim().is_empty() {
        env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_string())
    } else {
        cwd.to_string()
    };
    let Some(root) = rio::git_toplevel(&eff_cwd, false) else {
        return json!({"ok": false, "error": "not_in_git_repo"});
    };

    let (rc, mut trees, err) = list_worktrees(&root);
    if rc != 0 {
        return json!({"ok": false, "error": err.trim()});
    }

    for item in &mut trees {
        let wt_path = item
            .get("worktree")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if Path::new(&wt_path).is_dir() {
            let (rc_s, st_out, _) = rio::run_git(&wt_path, &["status", "--porcelain=v1"], 4.0);
            let dirty_count = if rc_s == 0 {
                st_out
                    .lines()
                    .filter(|ln| !ln.trim().is_empty())
                    .count()
            } else {
                0
            };
            item.insert("dirty".to_string(), Value::Bool(dirty_count > 0));
            item.insert("dirty_count".to_string(), json!(dirty_count));
        } else {
            item.insert("missing_on_disk".to_string(), Value::Bool(true));
        }
    }

    let (rc_wip, wip_out, _) = rio::run_git(
        &root,
        &[
            "for-each-ref",
            "--format=%(refname:short) %(objectname:short)",
            "refs/wip/",
            "refs/heads/wip/",
        ],
        4.0,
    );
    let wip_refs: Vec<String> = if rc_wip == 0 {
        wip_out
            .lines()
            .map(|ln| ln.trim().to_string())
            .filter(|ln| !ln.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    let wt_vals: Vec<Value> = trees.into_iter().map(Value::Object).collect();
    json!({
        "ok": true,
        "repo_root": rio::normalize_path(&root),
        "worktree_count": wt_vals.len(),
        "worktrees": wt_vals,
        "wip_snapshots": wip_refs,
    })
}

fn take_flag_value(args: &[String], idx: &mut usize, flag_name: &str) -> Result<String, String> {
    let arg = &args[*idx];
    if let Some((_, val)) = arg.split_once('=') {
        return Ok(val.to_string());
    }
    if *idx + 1 >= args.len() {
        return Err(format!("argument {} expected one argument", flag_name));
    }
    *idx += 1;
    Ok(args[*idx].clone())
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln_line(
            "usage: worktree_guard <audit|snapshot|remove|unlink-links> [options]",
        );
        return 2;
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            eprintln_line(
                "usage: worktree_guard <audit|snapshot|remove|unlink-links> [options]",
            );
            0
        }
        "audit" => {
            let mut cwd = String::new();
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--cwd" || a.starts_with("--cwd=") {
                    match take_flag_value(args, &mut i, "--cwd") {
                        Ok(v) => cwd = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard audit: {}", e));
                            return 2;
                        }
                    }
                } else {
                    eprintln_line(&format!("worktree_guard audit: unrecognized argument {}", a));
                    return 2;
                }
                i += 1;
            }
            let res = audit_worktrees(&cwd);
            rio::print_cli_json(&res, true);
            if res.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                0
            } else {
                1
            }
        }
        "snapshot" => {
            let mut worktree = String::new();
            let mut label = "manual".to_string();
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--worktree" || a.starts_with("--worktree=") {
                    match take_flag_value(args, &mut i, "--worktree") {
                        Ok(v) => worktree = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard snapshot: {}", e));
                            return 2;
                        }
                    }
                } else if a == "--label" || a.starts_with("--label=") {
                    match take_flag_value(args, &mut i, "--label") {
                        Ok(v) => label = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard snapshot: {}", e));
                            return 2;
                        }
                    }
                } else {
                    eprintln_line(&format!("worktree_guard snapshot: unrecognized argument {}", a));
                    return 2;
                }
                i += 1;
            }
            let eff_wt = if worktree.trim().is_empty() {
                env::current_dir()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| ".".to_string())
            } else {
                worktree
            };
            let res = snapshot_dirty_worktree(&eff_wt, &label);
            rio::print_cli_json(&res, true);
            if res.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                0
            } else {
                1
            }
        }
        "remove" => {
            let mut worktree = String::new();
            let mut repo = String::new();
            let mut no_snapshot = false;
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--no-snapshot" {
                    no_snapshot = true;
                } else if a == "--worktree" || a.starts_with("--worktree=") {
                    match take_flag_value(args, &mut i, "--worktree") {
                        Ok(v) => worktree = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard remove: {}", e));
                            return 2;
                        }
                    }
                } else if a == "--repo" || a.starts_with("--repo=") {
                    match take_flag_value(args, &mut i, "--repo") {
                        Ok(v) => repo = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard remove: {}", e));
                            return 2;
                        }
                    }
                } else {
                    eprintln_line(&format!("worktree_guard remove: unrecognized argument {}", a));
                    return 2;
                }
                i += 1;
            }
            if worktree.trim().is_empty() {
                eprintln_line("worktree_guard remove: --worktree is required");
                return 2;
            }
            let res = safe_remove_worktree(&worktree, &repo, !no_snapshot);
            rio::print_cli_json(&res, true);
            if res.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                0
            } else {
                1
            }
        }
        "unlink-links" => {
            let mut tree = String::new();
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--tree" || a.starts_with("--tree=") {
                    match take_flag_value(args, &mut i, "--tree") {
                        Ok(v) => tree = v,
                        Err(e) => {
                            eprintln_line(&format!("worktree_guard unlink-links: {}", e));
                            return 2;
                        }
                    }
                } else {
                    eprintln_line(&format!("worktree_guard unlink-links: unrecognized argument {}", a));
                    return 2;
                }
                i += 1;
            }
            if tree.trim().is_empty() {
                eprintln_line("worktree_guard unlink-links: --tree is required");
                return 2;
            }
            let (unlinked, errs) = unlink_directory_links(&tree);
            let ok = errs.is_empty();
            rio::print_cli_json(
                &json!({"ok": ok, "unlinked": unlinked, "errors": errs}),
                true,
            );
            if ok {
                0
            } else {
                1
            }
        }
        other => {
            eprintln_line(&format!("worktree_guard: unknown subcommand '{}'", other));
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn create_test_dir_link(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            let res = win32_sqlite::run_command_with_job(
                "cmd",
                &[
                    "/C".to_string(),
                    "mklink".to_string(),
                    "/J".to_string(),
                    link.to_string_lossy().into_owned(),
                    target.to_string_lossy().into_owned(),
                ],
                None,
                &[],
                None,
                Some(5000),
            )
            .unwrap();
            assert_eq!(res.code, 0);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).unwrap();
        }
    }

    #[test]
    fn test_junction_detection_and_safe_unlink() {
        let base = make_temp_dir("wguard-junc");
        let target = base.join("shared_node_modules");
        let wt_tree = base.join("wt_copy");
        let nested_dir = wt_tree.join("packages").join("app");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&nested_dir).unwrap();
        let sentinel = target.join("sentinel.txt");
        fs::write(&sentinel, "keep-me").unwrap();

        let link_path = nested_dir.join("node_modules");
        create_test_dir_link(&link_path, &target);

        assert!(!is_directory_link(&target));
        assert!(is_directory_link(&link_path));

        let (unlinked, errs) = unlink_directory_links(&wt_tree.to_string_lossy());
        assert!(errs.is_empty(), "unlink errors: {:?}", errs);
        assert_eq!(unlinked.len(), 1);
        assert!(!link_path.exists());
        assert!(sentinel.is_file());
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "keep-me");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_snapshot_and_safe_remove_worktree() {
        let base = make_temp_dir("wguard-git");
        let repo = base.join("repo");
        let wt = base.join("wt-worker");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        let (rc_init, _, _) = rio::run_git(&repo_s, &["init"], 5.0);
        if rc_init == 0 {
            let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
            fs::write(repo.join("README.md"), "base\n").unwrap();
            let _ = rio::run_git(&repo_s, &["add", "README.md"], 5.0);
            let _ = rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0);

            let (rc_add, _, _) =
                rio::run_git(&repo_s, &["worktree", "add", "-b", "swarm/w1", &wt_s], 5.0);
            assert_eq!(rc_add, 0);

            fs::write(wt.join("dirty.txt"), "wip\n").unwrap();
            let refused = safe_remove_worktree(&wt_s, &repo_s, false);
            assert_eq!(refused["ok"], json!(false));
            assert_eq!(refused["error"], json!("worktree_dirty_refused"));

            let removed = safe_remove_worktree(&wt_s, &repo_s, true);
            assert_eq!(removed["ok"], json!(true));
            assert!(!wt.exists());

            let audit = audit_worktrees(&repo_s);
            assert_eq!(audit["ok"], json!(true));
            assert!(!audit["wip_snapshots"].as_array().unwrap().is_empty());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_snapshot_for_removal_dirty_clean_ahead_conflicted_and_fails_closed() {
        let base = make_temp_dir("wguard-snap");

        let repo = base.join("repo");
        let wt_dirty = base.join("wt-dirty");
        let wt_clean = base.join("wt-clean-ahead");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        if rio::run_git(&repo_s, &["init"], 5.0).0 == 0 {
            let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
            fs::write(repo.join("base.txt"), "base\n").unwrap();
            let _ = rio::run_git(&repo_s, &["add", "base.txt"], 5.0);
            let _ = rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0);

            // 1. Dirty worktree -> mode: "commit" on wip/<label>-<YYYYMMDD>, real index untouched.
            let wt_dirty_s = wt_dirty.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(
                    &repo_s,
                    &["worktree", "add", "-b", "feat/dirty", &wt_dirty_s],
                    5.0
                )
                .0,
                0
            );
            fs::write(wt_dirty.join("untracked.txt"), "rescue me\n").unwrap();
            let snap_dirty =
                snapshot_for_removal(&wt_dirty_s, Some("feat-dirty"), Some("feat/dirty"))
                    .expect("dirty worktree must produce a commit snapshot");
            assert_eq!(snap_dirty["mode"], json!("commit"));
            assert_eq!(snap_dirty["files"], json!(1));
            let dirty_br = snap_dirty["branch"].as_str().unwrap();
            assert!(dirty_br.starts_with("wip/feat-dirty-"), "{}", snap_dirty);
            let dirty_head = snap_dirty["head"].as_str().unwrap();
            assert_eq!(
                rio::run_git(&repo_s, &["show", &format!("{}:untracked.txt", dirty_head)], 5.0).1,
                "rescue me\n"
            );
            let (rc_b1, branches1, _) =
                rio::run_git(&repo_s, &["branch", "--list", "wip/feat-dirty-*"], 5.0);
            assert_eq!(rc_b1, 0);
            assert!(!branches1.trim().is_empty());
            // Real worktree index must remain untouched (untracked.txt not staged into real index).
            let (_, diff_cached, _) = rio::run_git(&wt_dirty_s, &["diff", "--cached", "--name-only"], 5.0);
            assert!(diff_cached.trim().is_empty());

            // 2. Clean worktree with unreachable local commit -> mode: "ref"
            let wt_clean_s = wt_clean.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(
                    &repo_s,
                    &["worktree", "add", "-b", "feat/ahead", &wt_clean_s],
                    5.0
                )
                .0,
                0
            );
            let _ = rio::run_git(&wt_clean_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&wt_clean_s, &["config", "user.name", "Test"], 5.0);
            fs::write(wt_clean.join("committed.txt"), "ahead\n").unwrap();
            let _ = rio::run_git(&wt_clean_s, &["add", "committed.txt"], 5.0);
            let _ = rio::run_git(&wt_clean_s, &["commit", "-m", "ahead commit"], 5.0);
            let snap_clean =
                snapshot_for_removal(&wt_clean_s, Some("feat-ahead"), Some("feat/ahead"))
                    .expect("clean-ahead worktree must produce a ref snapshot");
            assert_eq!(snap_clean["mode"], json!("ref"));
            assert_eq!(snap_clean["files"], json!(0));
            assert!(snap_clean["ahead"].as_u64().unwrap_or(0) >= 1);
            let clean_br = snap_clean["branch"].as_str().unwrap();
            assert!(clean_br.starts_with("wip/feat-ahead-"), "{}", snap_clean);
            let (_, branches2, _) =
                rio::run_git(&repo_s, &["branch", "--list", "wip/feat-ahead-*"], 5.0);
            assert!(!branches2.trim().is_empty());

            // 2b. Staged index (V2) + worktree reverted to HEAD (V1) preserves BOTH V1 and V2 in both snapshot_for_removal and safe_remove_worktree!
            let wt_staged_hook = base.join("wt-staged-hook");
            let wt_staged_hook_s = wt_staged_hook.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(&repo_s, &["worktree", "add", "-b", "feat/staged-hook", &wt_staged_hook_s], 5.0).0,
                0
            );
            fs::write(wt_staged_hook.join("base.txt"), "staged-v2\n").unwrap();
            assert_eq!(rio::run_git(&wt_staged_hook_s, &["add", "base.txt"], 5.0).0, 0);
            fs::write(wt_staged_hook.join("base.txt"), "base\n").unwrap();
            let snap_hook = snapshot_for_removal(&wt_staged_hook_s, Some("staged-hook"), Some("feat/staged-hook")).unwrap();
            let tip_hook = snap_hook["head"].as_str().unwrap().to_string();
            let st_hook = snap_hook["staged_commit"].as_str().unwrap().to_string();
            assert_ne!(tip_hook, st_hook);
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:base.txt", tip_hook)], 5.0).1, "base\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:base.txt", st_hook)], 5.0).1, "staged-v2\n");

            let wt_staged_rm = base.join("wt-staged-rm");
            let wt_staged_rm_s = wt_staged_rm.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(&repo_s, &["worktree", "add", "-b", "feat/staged-rm", &wt_staged_rm_s], 5.0).0,
                0
            );
            fs::write(wt_staged_rm.join("base.txt"), "staged-rm-v2\n").unwrap();
            assert_eq!(rio::run_git(&wt_staged_rm_s, &["add", "base.txt"], 5.0).0, 0);
            fs::write(wt_staged_rm.join("base.txt"), "base\n").unwrap();
            let rm_res = safe_remove_worktree(&wt_staged_rm_s, &repo_s, true);
            assert_eq!(rm_res["ok"], json!(true), "{}", rm_res);
            assert!(!wt_staged_rm.exists());
            let tip_rm = rm_res["snapshot"]["commit"].as_str().unwrap().to_string();
            let st_rm = rm_res["snapshot"]["staged_commit"].as_str().unwrap().to_string();
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:base.txt", tip_rm)], 5.0).1, "base\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:base.txt", st_rm)], 5.0).1, "staged-rm-v2\n");

            // 2c. Clean detached-HEAD worktree with unreachable local commit is snapshotted before safe_remove_worktree deletes it.
            let wt_detached = base.join("wt-detached-ahead");
            let wt_detached_s = wt_detached.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_detached_s, "HEAD"], 5.0).0,
                0
            );
            let _ = rio::run_git(&wt_detached_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&wt_detached_s, &["config", "user.name", "Test"], 5.0);
            fs::write(wt_detached.join("detached.txt"), "keep-commit\n").unwrap();
            assert_eq!(rio::run_git(&wt_detached_s, &["add", "detached.txt"], 5.0).0, 0);
            assert_eq!(rio::run_git(&wt_detached_s, &["commit", "-m", "detached ahead"], 5.0).0, 0);
            let detached_oid = rio::git_head_oid(&wt_detached_s);
            let rm_det = safe_remove_worktree(&wt_detached_s, &repo_s, true);
            assert_eq!(rm_det["ok"], json!(true), "{}", rm_det);
            assert!(!wt_detached.exists());
            assert_eq!(rm_det["snapshot"]["mode"], json!("ref"));
            assert_eq!(rm_det["snapshot"]["head"], json!(detached_oid));
            let snap_br = rm_det["snapshot"]["branch"].as_str().unwrap();
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:detached.txt", snap_br)], 5.0).1, "keep-commit\n");

            // 2d. Conflicted index (a.rs unmerged) + staged user files at b.rs, .cwg-unmerged/stage2/a.rs, and stage2/a.rs + reverted worktree preserves ALL staged, worktree, and conflict trees without collision!
            assert_eq!(rio::run_git(&repo_s, &["branch", "conflict-src"], 5.0).0, 0);
            fs::write(repo.join("a.rs"), "ours-conflict\n").unwrap();
            fs::write(repo.join("b.rs"), "base-b\n").unwrap();
            assert_eq!(rio::run_git(&repo_s, &["add", "a.rs", "b.rs"], 5.0).0, 0);
            assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main conflict side"], 5.0).0, 0);
            let conflict_target_oid = rio::git_head_oid(&repo_s);
            assert!(!conflict_target_oid.is_empty());

            let wt_conf = base.join("wt-conflict-staged");
            let wt_conf_s = wt_conf.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(&repo_s, &["worktree", "add", &wt_conf_s, "conflict-src"], 5.0).0,
                0
            );
            let _ = rio::run_git(&wt_conf_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&wt_conf_s, &["config", "user.name", "Test"], 5.0);
            fs::write(wt_conf.join("a.rs"), "theirs-conflict\n").unwrap();
            fs::write(wt_conf.join("b.rs"), "base-b\n").unwrap();
            assert_eq!(rio::run_git(&wt_conf_s, &["add", "a.rs", "b.rs"], 5.0).0, 0);
            assert_eq!(rio::run_git(&wt_conf_s, &["commit", "-m", "branch conflict side"], 5.0).0, 0);
            let (rc_merge, _, _) = rio::run_git(&wt_conf_s, &["merge", &conflict_target_oid], 5.0);
            assert_ne!(rc_merge, 0, "expected real merge conflict");
            assert!(!rio::run_git(&wt_conf_s, &["ls-files", "-u"], 5.0).1.trim().is_empty());

            fs::create_dir_all(wt_conf.join(".cwg-unmerged").join("stage2")).unwrap();
            fs::create_dir_all(wt_conf.join("stage2")).unwrap();
            fs::write(wt_conf.join(".cwg-unmerged").join("stage2").join("a.rs"), "user-staged-cwg\n").unwrap();
            fs::write(wt_conf.join("stage2").join("a.rs"), "user-staged-s2\n").unwrap();
            fs::write(wt_conf.join("b.rs"), "staged-b-v2\n").unwrap();
            assert_eq!(
                rio::run_git(&wt_conf_s, &["add", "b.rs", ".cwg-unmerged/stage2/a.rs", "stage2/a.rs"], 5.0).0,
                0
            );
            fs::write(wt_conf.join(".cwg-unmerged").join("stage2").join("a.rs"), "user-wt-cwg\n").unwrap();
            fs::write(wt_conf.join("stage2").join("a.rs"), "user-wt-s2\n").unwrap();
            fs::write(wt_conf.join("b.rs"), "base-b\n").unwrap();

            let rm_conf = safe_remove_worktree(&wt_conf_s, &repo_s, true);
            assert_eq!(rm_conf["ok"], json!(true), "{}", rm_conf);
            assert!(!wt_conf.exists());
            let tip_c = rm_conf["snapshot"]["commit"].as_str().unwrap().to_string();
            let st_c = rm_conf["snapshot"]["staged_commit"].as_str().unwrap().to_string();
            let cf_c = rm_conf["snapshot"]["conflicts_commit"].as_str().unwrap().to_string();
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:b.rs", st_c)], 5.0).1, "staged-b-v2\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:.cwg-unmerged/stage2/a.rs", st_c)], 5.0).1, "user-staged-cwg\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:stage2/a.rs", st_c)], 5.0).1, "user-staged-s2\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:b.rs", tip_c)], 5.0).1, "base-b\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:.cwg-unmerged/stage2/a.rs", tip_c)], 5.0).1, "user-wt-cwg\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:stage2/a.rs", tip_c)], 5.0).1, "user-wt-s2\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:stage2/a.rs", cf_c)], 5.0).1, "theirs-conflict\n");
            assert_eq!(rio::run_git(&repo_s, &["show", &format!("{}:stage3/a.rs", cf_c)], 5.0).1, "ours-conflict\n");
            assert_eq!(rio::run_git(&repo_s, &["merge-base", "--is-ancestor", &st_c, &tip_c], 5.0).0, 0);
            assert_eq!(rio::run_git(&repo_s, &["merge-base", "--is-ancestor", &cf_c, &tip_c], 5.0).0, 0);
        }

        // 3. Non-repo path returns None from snapshot_for_removal and fails closed with git_status_failed in safe_remove_worktree.
        let not_repo = base.join("not-a-repo");
        fs::create_dir_all(&not_repo).unwrap();
        assert!(snapshot_for_removal(&not_repo.to_string_lossy(), None, None).is_none());
        let failed = safe_remove_worktree(&not_repo.to_string_lossy(), "", false);
        assert_eq!(failed["ok"], json!(false));
        assert!(failed["error"].as_str().unwrap().starts_with("git_status_failed:"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_anom_5130b95d_leftover_worktree_without_dot_git_refuses_parent_escape() {
        const { assert!(WORKTREE_REMOVE_TIMEOUT_SECS >= 180.0) };

        let base = make_temp_dir("wguard-anom-5130b95d");
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let wt = repo.join("codex-worktrees").join("leftover-wt");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("dirty.txt"), "clean-base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "dirty.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "ci/leftover", &wt_s], 5.0).0,
            0
        );
        fs::write(repo.join("dirty.txt"), "parent-dirty\n").unwrap();

        // Simulate partial removal having deleted `.git` while files remain in `leftover-wt`.
        let wt_dot_git = wt.join(".git");
        if wt_dot_git.is_dir() {
            fs::remove_dir_all(&wt_dot_git).unwrap();
        } else {
            fs::remove_file(&wt_dot_git).unwrap();
        }
        fs::write(wt.join("keep.txt"), "leftover-file\n").unwrap();

        let res = safe_remove_worktree(&wt_s, "", true);
        assert_eq!(res["ok"], json!(false), "{}", res);
        assert!(
            res["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("not_a_git_worktree_root:"),
            "{}",
            res
        );
        let (_, wip_refs, _) = rio::run_git(&repo_s, &["for-each-ref", "refs/wip"], 5.0);
        assert!(wip_refs.trim().is_empty(), "unexpected parent wip refs: {}", wip_refs);
        assert_eq!(fs::read_to_string(repo.join("dirty.txt")).unwrap(), "parent-dirty\n");
        assert!(wt.join("keep.txt").is_file());

        // Verify unlink_directory_links skips regular files while still unlinking subdir junctions/links.
        let shared = base.join("shared-pkg");
        fs::create_dir_all(&shared).unwrap();
        let kept_sentinel = shared.join("index.js");
        fs::write(&kept_sentinel, "module.exports = 1;\n").unwrap();
        let sub_dir = wt.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_file = sub_dir.join("regular.txt");
        fs::write(&sub_file, "plain\n").unwrap();
        let sub_link = sub_dir.join("linked_pkg");
        create_test_dir_link(&sub_link, &shared);
        let (unlinked, errs) = unlink_directory_links(&wt_s);
        assert!(errs.is_empty(), "{:?}", errs);
        assert_eq!(unlinked.len(), 1);
        assert!(!sub_link.exists());
        assert!(sub_file.is_file());
        assert!(kept_sentinel.is_file());

        // Regression for Codex Round 1 Finding 1: leftover `.git`-less worktree inside a `$HOME/.git` dotfiles repo
        // where `git_toplevel(..., false)` returns `None` MUST refuse with `not_a_git_worktree_root:` without touching `$HOME/.git`.
        let _lock = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct HomeEnvGuard {
            prev_up: Option<std::ffi::OsString>,
            prev_home: Option<std::ffi::OsString>,
        }
        impl Drop for HomeEnvGuard {
            fn drop(&mut self) {
                match &self.prev_up {
                    Some(v) => env::set_var("USERPROFILE", v),
                    None => env::remove_var("USERPROFILE"),
                }
                match &self.prev_home {
                    Some(v) => env::set_var("HOME", v),
                    None => env::remove_var("HOME"),
                }
            }
        }
        let _home_guard = HomeEnvGuard {
            prev_up: env::var_os("USERPROFILE"),
            prev_home: env::var_os("HOME"),
        };
        let fake_home = base.join("fake-home");
        let fake_home_s = fake_home.to_string_lossy().into_owned();
        let home_wt = fake_home.join("codex-worktrees").join("ignored-leftover");
        let home_wt_s = home_wt.to_string_lossy().into_owned();
        fs::create_dir_all(&fake_home).unwrap();
        assert_eq!(rio::run_git(&fake_home_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&fake_home_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&fake_home_s, &["config", "user.name", "Test"], 5.0);
        fs::write(fake_home.join(".gitignore"), "codex-worktrees/\n").unwrap();
        fs::write(fake_home.join("dots.txt"), "v1\n").unwrap();
        assert_eq!(rio::run_git(&fake_home_s, &["add", ".gitignore", "dots.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&fake_home_s, &["commit", "-m", "init home"], 5.0).0, 0);
        fs::write(fake_home.join("dots.txt"), "v2\n").unwrap();
        assert_eq!(rio::run_git(&fake_home_s, &["add", "dots.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&fake_home_s, &["commit", "-m", "ahead local commit"], 5.0).0, 0);
        fs::create_dir_all(&home_wt).unwrap();
        fs::write(home_wt.join("leftover.txt"), "untracked-ignored\n").unwrap();
        env::set_var("USERPROFILE", &fake_home);
        env::set_var("HOME", &fake_home);
        assert!(
            rio::git_toplevel(&home_wt_s, false).is_none(),
            "non-home git_toplevel must return None inside $HOME"
        );
        let home_res = safe_remove_worktree(&home_wt_s, "", true);
        assert_eq!(home_res["ok"], json!(false), "{}", home_res);
        assert!(
            home_res["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("not_a_git_worktree_root:"),
            "{}",
            home_res
        );
        let (_, home_refs, _) = rio::run_git(&fake_home_s, &["for-each-ref", "refs/"], 5.0);
        assert!(
            !home_refs.contains("wip/"),
            "must never create wip/ branch in $HOME dotfiles repo: {}",
            home_refs
        );
        assert!(home_wt.join("leftover.txt").is_file());
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_dirty_worktree_snapshot_preserves_nul() {
        struct NulCleanup(PathBuf);
        impl Drop for NulCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(rio::win32_fs_path(&self.0).as_ref());
            }
        }
        let base = make_temp_dir("wguard-anom-7555f123-nul");
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let wt = base.join("wt-nul");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("tracked.txt"), "base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/nul-test", &wt_s], 5.0).0,
            0
        );
        fs::write(wt.join("tracked.txt"), "modified-alongside-nul\n").unwrap();
        let sub_dir = wt.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let nul_path = wt.join("NUL");
        let sub_nul_path = sub_dir.join("NUL");
        let _nul_cleanup = NulCleanup(nul_path.clone());
        let _sub_nul_cleanup = NulCleanup(sub_nul_path.clone());
        {
            use std::io::Write;
            let mut fh = fs::File::create(rio::win32_fs_path(&nul_path).as_ref()).unwrap();
            fh.write_all(b"dirty-nul-payload\n").unwrap();
            let mut fh2 = fs::File::create(rio::win32_fs_path(&sub_nul_path).as_ref()).unwrap();
            fh2.write_all(b"nested-nul-payload\n").unwrap();
        }

        let refused = safe_remove_worktree(&wt_s, &repo_s, false);
        assert_eq!(refused["ok"], json!(false), "{}", refused);
        assert_eq!(refused["error"], json!("worktree_dirty_refused"), "{}", refused);
        assert!(
            fs::symlink_metadata(rio::win32_fs_path(&nul_path).as_ref()).is_ok(),
            "NUL file must still exist after refused removal"
        );

        let removed = safe_remove_worktree(&wt_s, &repo_s, true);
        let snap_commit = removed["snapshot"]["commit"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(!snap_commit.is_empty(), "expected dirty snapshot commit: {}", removed);
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:tracked.txt", snap_commit)], 5.0).1,
            "modified-alongside-nul\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:NUL", snap_commit)], 5.0).1,
            "dirty-nul-payload\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:sub/NUL", snap_commit)], 5.0).1,
            "nested-nul-payload\n"
        );
        assert_eq!(removed["ok"], json!(true), "{}", removed);
        assert_eq!(removed["worktree_removed"], json!(true), "{}", removed);
        assert!(!wt.exists(), "wt-nul should be removed: {}", removed);
        let (_, wt_list, _) = rio::run_git(&repo_s, &["worktree", "list", "--porcelain"], 5.0);
        assert!(
            !wt_list.contains("wt-nul"),
            "admin worktree entry for wt-nul must be gone: {}",
            wt_list
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_physical_delete_gate_and_unpreserved_file_protection() {
        struct NulCleanup(PathBuf);
        impl Drop for NulCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(rio::win32_fs_path(&self.0).as_ref());
            }
        }
        let base = make_temp_dir("wguard-anom-7555f123-gate");
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let wt = base.join("wt-long-guard");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("tracked.txt"), "base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0).0, 0);
        let head_oid = rio::git_head_oid(&repo_s);
        assert!(!head_oid.is_empty());

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/long-guard", &wt_s], 5.0).0,
            0
        );

        assert!(!is_physical_delete_failure(
            "fatal: 'wt' contains modified or untracked files, use --force to delete it",
            &wt
        ));
        assert!(!is_physical_delete_failure(
            "fatal: cannot remove a locked working tree; use 'remove -f -f' to override",
            &wt
        ));
        assert!(!is_physical_delete_failure(
            "fatal: working trees containing submodules cannot be moved or removed",
            &wt
        ));
        assert!(is_physical_delete_failure(
            "error: failed to delete 'wt': Invalid argument",
            &wt
        ));

        let deep_dir = wt
            .join("x".repeat(75))
            .join("y".repeat(75))
            .join("z".repeat(75));
        fs::create_dir_all(rio::win32_fs_path(&deep_dir).as_ref()).unwrap();
        let long_file = deep_dir.join("build.out");
        assert!(long_file.as_os_str().len() >= 250);
        fs::write(
            rio::win32_fs_path(&long_file).as_ref(),
            "unsnapshotted-build-output\n",
        )
        .unwrap();

        let refused = safe_remove_worktree(&wt_s, &repo_s, false);
        assert_eq!(refused["ok"], json!(false), "{}", refused);
        assert_eq!(
            fs::read_to_string(rio::win32_fs_path(&long_file).as_ref()).unwrap(),
            "unsnapshotted-build-output\n",
            "unpreserved long untracked file must never be deleted when snapshot_dirty=false"
        );

        let preserved = load_preserved_tree_blobs(&repo_s, &head_oid).unwrap();
        let unpreserved_nul = wt.join("NUL");
        let _nul_cleanup = NulCleanup(unpreserved_nul.clone());
        {
            use std::io::Write;
            let mut fh = fs::File::create(rio::win32_fs_path(&unpreserved_nul).as_ref()).unwrap();
            fh.write_all(b"unpreserved-nul\n").unwrap();
        }
        assert!(
            open_and_verify_preserved_file(&wt_s, "NUL", &unpreserved_nul, &preserved).is_err(),
            "must refuse verifying unpreserved NUL"
        );
        assert!(
            fs::symlink_metadata(rio::win32_fs_path(&unpreserved_nul).as_ref()).is_ok(),
            "unpreserved NUL must still exist after refusal"
        );
        fs::remove_file(rio::win32_fs_path(&unpreserved_nul).as_ref()).unwrap();

        // Concurrent writer lock, post-snapshot modification, and post-snapshot new untracked file must all abort without deleting ANY file.
        let wt_race = base.join("wt-race-check");
        let wt_race_s = wt_race.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/race-check", &wt_race_s], 5.0).0,
            0
        );
        fs::write(wt_race.join("tracked.txt"), "snap-content\n").unwrap();
        let race_nul = wt_race.join("NUL");
        let _race_nul_cleanup = NulCleanup(race_nul.clone());
        {
            use std::io::Write;
            let mut fh = fs::File::create(rio::win32_fs_path(&race_nul).as_ref()).unwrap();
            fh.write_all(b"race-nul-payload\n").unwrap();
        }
        let snap_res = snapshot_dirty_worktree(&wt_race_s, "race-snap");
        assert_eq!(snap_res["ok"], json!(true), "{}", snap_res);
        let snap_oid = snap_res["commit"].as_str().unwrap().to_string();
        let snap_blobs = load_preserved_tree_blobs(&repo_s, &snap_oid).unwrap();
        let race_admin = unlocked_linked_worktree_admin_dir(&wt_race).unwrap();
        let race_idx_sha = worktree_index_sha256(&race_admin).unwrap();

        {
            let _held_writer = fs::OpenOptions::new()
                .write(true)
                .open(wt_race.join("tracked.txt"))
                .unwrap();
            assert!(
                remove_verified_dirty_worktree_windows(&wt_race_s, &wt_race, &race_admin, &snap_blobs, &race_idx_sha).is_err(),
                "held concurrent writer lock must abort deletion cleanly"
            );
        }
        assert_eq!(fs::read_to_string(wt_race.join("tracked.txt")).unwrap(), "snap-content\n");
        assert!(fs::symlink_metadata(rio::win32_fs_path(&race_nul).as_ref()).is_ok());

        fs::write(wt_race.join("tracked.txt"), "edited-after-snapshot\n").unwrap();
        let (mod_err, _) = remove_verified_dirty_worktree_windows(&wt_race_s, &wt_race, &race_admin, &snap_blobs, &race_idx_sha)
            .unwrap_err();
        assert_eq!(mod_err, "worktree_changed_after_snapshot");
        assert_eq!(
            fs::read_to_string(wt_race.join("tracked.txt")).unwrap(),
            "edited-after-snapshot\n"
        );
        assert!(fs::symlink_metadata(rio::win32_fs_path(&race_nul).as_ref()).is_ok());

        fs::write(wt_race.join("tracked.txt"), "snap-content\n").unwrap();
        fs::write(wt_race.join("new_build.txt"), "unsaved-new-artifact\n").unwrap();
        assert!(
            remove_verified_dirty_worktree_windows(&wt_race_s, &wt_race, &race_admin, &snap_blobs, &race_idx_sha).is_err(),
            "post-snapshot new untracked file must abort deletion cleanly"
        );
        assert_eq!(fs::read_to_string(wt_race.join("tracked.txt")).unwrap(), "snap-content\n");
        assert_eq!(fs::read_to_string(wt_race.join("new_build.txt")).unwrap(), "unsaved-new-artifact\n");
        assert!(fs::symlink_metadata(rio::win32_fs_path(&race_nul).as_ref()).is_ok());

        let admin_ref = unlocked_linked_worktree_admin_dir(&wt_race).unwrap();
        let _ = fs::remove_file(wt_race.join("new_build.txt"));
        remove_verified_dirty_worktree_windows(&wt_race_s, &wt_race, &admin_ref, &snap_blobs, &race_idx_sha)
            .unwrap();
        assert!(!wt_race.exists());
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_branch_gitattributes_crlf_nul_removed_cleanly_after_dot_git_gone() {
        struct NulCleanup(Vec<PathBuf>);
        impl Drop for NulCleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    let fs_p = rio::win32_fs_path(p);
                    if fs::symlink_metadata(fs_p.as_ref()).is_ok() {
                        if let Ok((f, _, a)) = win32_sqlite::open_exclusive_plain_file_for_delete(p)
                        {
                            let _ = win32_sqlite::mark_open_file_for_delete(&f, a);
                        } else {
                            let _ = fs::remove_file(fs_p.as_ref());
                        }
                    }
                }
            }
        }
        let base = make_temp_dir("wguard-anom-7555f123-attrs");
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let wt = base.join("wt-attrs-nul");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "core.autocrlf", "false"], 5.0);
        fs::write(repo.join("tracked.txt"), "main-line\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main init without gitattributes"], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/attrs-nul", &wt_s], 5.0).0,
            0
        );
        let _ = rio::run_git(&wt_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_s, &["config", "user.name", "Test"], 5.0);
        fs::write(wt.join(".gitattributes"), "NUL text eol=lf\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", ".gitattributes"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["commit", "-m", "branch gitattributes for NUL"], 5.0).0, 0);

        let root_nul = wt.join("NUL");
        let sub_dir = wt.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_nul = sub_dir.join("NUL");
        let _nul_cleanup = NulCleanup(vec![root_nul.clone(), sub_nul.clone()]);
        {
            let mut fh = fs::File::create(rio::win32_fs_path(&root_nul).as_ref()).unwrap();
            fh.write_all(b"crlf-line1\r\ncrlf-line2\r\n").unwrap();
            let mut fh2 = fs::File::create(rio::win32_fs_path(&sub_nul).as_ref()).unwrap();
            fh2.write_all(b"sub-crlf\r\n").unwrap();
        }
        let fs_sub_nul = rio::win32_fs_path(&sub_nul);
        let mut perms = fs::symlink_metadata(fs_sub_nul.as_ref()).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(fs_sub_nul.as_ref(), perms).unwrap();

        let removed = safe_remove_worktree(&wt_s, &repo_s, true);
        assert_eq!(removed["ok"], json!(true), "{}", removed);
        assert_eq!(removed["worktree_removed"], json!(true), "{}", removed);
        assert!(!wt.exists(), "wt-attrs-nul should be completely removed: {}", removed);
        let snap_commit = removed["snapshot"]["commit"].as_str().unwrap_or("");
        assert!(!snap_commit.is_empty(), "{}", removed);
        let (rc_cat, raw_nul, _) = rio::run_git_raw(
            &repo_s,
            &["cat-file", "-p", &format!("{}:NUL", snap_commit)],
            5.0,
            None,
            &[],
        );
        assert_eq!(rc_cat, 0);
        assert_eq!(raw_nul, b"crlf-line1\ncrlf-line2\n");
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_dirty_worktree_with_ignored_dir_and_concurrent_staged_file() {
        struct NulCleanup(PathBuf);
        impl Drop for NulCleanup {
            fn drop(&mut self) {
                let fs_p = rio::win32_fs_path(&self.0);
                if fs::symlink_metadata(fs_p.as_ref()).is_ok() {
                    if let Ok((f, _, a)) = win32_sqlite::open_exclusive_plain_file_for_delete(&self.0) {
                        let _ = win32_sqlite::mark_open_file_for_delete(&f, a);
                    } else {
                        let _ = fs::remove_file(fs_p.as_ref());
                    }
                }
            }
        }
        let base = make_temp_dir("wguard-anom-7555f123-ignored");
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let wt = base.join("wt-ignored");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join(".gitignore"), "build/\n").unwrap();
        fs::write(repo.join("tracked.txt"), "base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", ".gitignore", "tracked.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/ign-test", &wt_s], 5.0).0,
            0
        );
        fs::create_dir_all(wt.join("build")).unwrap();
        fs::write(wt.join("build").join("artifact.o"), "ignored-obj\n").unwrap();
        fs::write(wt.join("tracked.txt"), "dirty-with-ignored\n").unwrap();
        let wt_nul = wt.join("NUL");
        let _nul_cleanup = NulCleanup(wt_nul.clone());
        {
            use std::io::Write;
            let mut fh = fs::File::create(rio::win32_fs_path(&wt_nul).as_ref()).unwrap();
            fh.write_all(b"ignored-dir-nul\n").unwrap();
        }

        let snap_res = snapshot_dirty_worktree(&wt_s, "ign-snap");
        assert_eq!(snap_res["ok"], json!(true), "{}", snap_res);
        let snap_oid = snap_res["commit"].as_str().unwrap().to_string();
        let snap_blobs = load_preserved_tree_blobs(&repo_s, &snap_oid).unwrap();
        let admin_dir = unlocked_linked_worktree_admin_dir(&wt).unwrap();
        let idx_sha = worktree_index_sha256(&admin_dir).unwrap();

        fs::write(wt.join("staged_new.txt"), "concurrently-staged\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "staged_new.txt"], 5.0).0, 0);
        assert!(
            remove_verified_dirty_worktree_windows(&wt_s, &wt, &admin_dir, &snap_blobs, &idx_sha).is_err(),
            "concurrently staged A file must abort without deleting anything"
        );
        assert_eq!(fs::read_to_string(wt.join("staged_new.txt")).unwrap(), "concurrently-staged\n");
        assert_eq!(fs::read_to_string(wt.join("tracked.txt")).unwrap(), "dirty-with-ignored\n");
        assert_eq!(fs::read_to_string(wt.join("build").join("artifact.o")).unwrap(), "ignored-obj\n");
        assert!(fs::symlink_metadata(rio::win32_fs_path(&wt_nul).as_ref()).is_ok());

        assert_eq!(rio::run_git(&wt_s, &["reset", "HEAD", "--", "staged_new.txt"], 5.0).0, 0);
        fs::remove_file(wt.join("staged_new.txt")).unwrap();

        let removed = safe_remove_worktree(&wt_s, &repo_s, true);
        assert_eq!(removed["ok"], json!(true), "{}", removed);
        assert_eq!(removed["worktree_removed"], json!(true), "{}", removed);
        assert!(!wt.exists(), "worktree with ignored dir must be removed cleanly: {}", removed);
        let snap2 = removed["snapshot"]["commit"].as_str().unwrap();
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:tracked.txt", snap2)], 5.0).1,
            "dirty-with-ignored\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:NUL", snap2)], 5.0).1,
            "ignored-dir-nul\n"
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_dirty_worktree_with_clean_and_dirty_submodule() {
        let base = make_temp_dir("wguard-anom-7555f123-submod");
        let _guard = TempDirGuard(base.clone());
        let sub_origin = base.join("sub_origin.git");
        let sub_seed = base.join("sub_seed");
        let repo = base.join("repo");
        let wt = base.join("wt-submod");
        let wt2 = base.join("wt-submod-deinit");
        fs::create_dir_all(&sub_origin).unwrap();
        fs::create_dir_all(&sub_seed).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let sub_origin_s = sub_origin.to_string_lossy().into_owned();
        let sub_seed_s = sub_seed.to_string_lossy().into_owned();
        let repo_s = repo.to_string_lossy().into_owned();
        let wt_s = wt.to_string_lossy().into_owned();
        let wt2_s = wt2.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&sub_origin_s, &["init", "--bare", "-b", "main"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.name", "Test"], 5.0);
        fs::write(sub_seed.join("sub.txt"), "sub-v1\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "sub init"], 5.0).0, 0);
        let c1_oid = rio::git_head_oid(&sub_seed_s);
        assert!(!c1_oid.is_empty());
        assert_eq!(rio::run_git(&sub_seed_s, &["remote", "add", "origin", &sub_origin_s], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["push", "-u", "origin", "main"], 10.0).0, 0);

        assert_eq!(rio::run_git(&repo_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("tracked.txt"), "main-base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["-c", "protocol.file.allow=always", "submodule", "add", &sub_origin_s, "submod"],
                15.0,
            )
            .0,
            0
        );
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main with submod"], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/submod-test", &wt_s], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                &wt_s,
                &["-c", "protocol.file.allow=always", "submodule", "update", "--init"],
                15.0,
            )
            .0,
            0
        );

        // 0. Zero-deletion depth limit pre-validation aborts before deleting parent files.
        let head_blobs = load_preserved_tree_blobs(&repo_s, &rio::git_head_oid(&repo_s)).unwrap();
        let wt_admin_pre = unlocked_linked_worktree_admin_dir(&wt).unwrap();
        let mut depth_state = SubmoduleBackupState {
            wt_path: &wt,
            admin_dir: &wt_admin_pre,
            common_git_dir: &repo.join(".git"),
            snap_id: "depth-test".to_string(),
            preserved_gitdirs: HashMap::new(),
            snapshots: Vec::new(),
        };
        let depth_err = remove_verified_tree_contents(
            &wt_s,
            &wt,
            &mut depth_state,
            &head_blobs,
            None,
            1,
        )
        .unwrap_err();
        assert_eq!(depth_err, "submodule_depth_exceeded");
        assert!(wt.join("tracked.txt").is_file());

        // 1. Dirty submodule working file refuses and leaves both parent and submodule untouched.
        fs::write(wt.join("tracked.txt"), "dirty-parent\n").unwrap();
        fs::write(wt.join("submod").join("sub.txt"), "dirty-submodule\n").unwrap();
        let refused_dirty = safe_remove_worktree(&wt_s, &repo_s, true);
        assert_eq!(refused_dirty["ok"], json!(false), "{}", refused_dirty);
        assert!(
            refused_dirty["error"]
                .as_str()
                .unwrap_or("")
                .contains("dirty_submodule_refused"),
            "{}",
            refused_dirty
        );
        assert_eq!(fs::read_to_string(wt.join("submod").join("sub.txt")).unwrap(), "dirty-submodule\n");
        assert_eq!(fs::read_to_string(wt.join("tracked.txt")).unwrap(), "dirty-parent\n");

        let wt_sub_s = wt.join("submod").to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&wt_sub_s, &["checkout", "--", "sub.txt"], 5.0).0, 0);

        // 2. Clean submodule with stale remote ref (post-force-push), local unpushed branch, detached reflog commit, stash, and ReadOnly packfiles: preserves ALL losslessly.
        assert_eq!(rio::run_git(&sub_seed_s, &["checkout", "-b", "feature"], 5.0).0, 0);
        fs::write(sub_seed.join("sub.txt"), "remote-old-v1\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "old feature"], 5.0).0, 0);
        let old_feature_oid = rio::git_head_oid(&sub_seed_s);
        assert_eq!(rio::run_git(&sub_seed_s, &["push", "origin", "feature"], 10.0).0, 0);
        assert_eq!(rio::run_git(&wt_sub_s, &["fetch", "origin"], 10.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["checkout", "main"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["push", "origin", "+main:feature"], 10.0).0, 0);

        let _ = rio::run_git(&wt_sub_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_sub_s, &["config", "user.name", "Test"], 5.0);
        assert_eq!(rio::run_git(&wt_sub_s, &["checkout", "-b", "local-wip"], 5.0).0, 0);
        fs::write(wt.join("submod").join("sub.txt"), "local-branch-edit\n").unwrap();
        assert_eq!(rio::run_git(&wt_sub_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_sub_s, &["commit", "-m", "local unpushed commit"], 5.0).0, 0);
        let c_local = rio::git_head_oid(&wt_sub_s);
        assert_ne!(c_local, c1_oid);

        assert_eq!(rio::run_git(&wt_sub_s, &["checkout", "--detach", &c1_oid], 5.0).0, 0);
        fs::write(wt.join("submod").join("sub.txt"), "detached-reflog-edit\n").unwrap();
        assert_eq!(rio::run_git(&wt_sub_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_sub_s, &["commit", "-m", "detached reflog commit"], 5.0).0, 0);
        let c_det = rio::git_head_oid(&wt_sub_s);

        assert_eq!(rio::run_git(&wt_sub_s, &["checkout", "--detach", &c1_oid], 5.0).0, 0);
        fs::write(wt.join("submod").join("sub.txt"), "stashed-sub-edit\n").unwrap();
        assert_eq!(rio::run_git(&wt_sub_s, &["stash", "push", "-m", "unsaved stash"], 5.0).0, 0);
        let c_stash = rio::run_git(&wt_sub_s, &["rev-parse", "refs/stash"], 5.0)
            .1
            .trim()
            .to_string();
        assert_eq!(rio::run_git(&wt_sub_s, &["gc"], 15.0).0, 0);

        let wt_admin_dir = unlocked_linked_worktree_admin_dir(&wt).unwrap();
        let pack_dir = wt_admin_dir.join("modules").join("submod").join("objects").join("pack");
        let has_readonly_pack = fs::read_dir(&pack_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|ent| {
                ent.metadata()
                    .map(|m| m.permissions().readonly())
                    .unwrap_or(false)
            });
        assert!(
            has_readonly_pack,
            "expected ReadOnly packfile in {} after git gc",
            pack_dir.display()
        );

        let removed = safe_remove_worktree(&wt_s, &repo_s, true);
        assert_eq!(removed["ok"], json!(true), "{}", removed);
        assert_eq!(removed["worktree_removed"], json!(true), "{}", removed);
        assert!(!wt.exists(), "wt-submod should be removed: {}", removed);
        assert!(!wt_admin_dir.exists(), "admin_dir should be removed: {}", removed);
        let snap_commit = removed["snapshot"]["commit"].as_str().unwrap();
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:tracked.txt", snap_commit)], 5.0).1,
            "dirty-parent\n"
        );
        let (_, wt_list, _) = rio::run_git(&repo_s, &["worktree", "list", "--porcelain"], 5.0);
        assert!(!wt_list.contains("wt-submod"), "{}", wt_list);

        let sub_snaps = removed["submodule_snapshots"].as_array().unwrap();
        assert_eq!(sub_snaps.len(), 1, "{}", removed);
        let bak_repo = sub_snaps[0]["backup_repo"].as_str().unwrap();
        let ref_pfx = sub_snaps[0]["ref_prefix"].as_str().unwrap();
        assert_eq!(
            rio::run_git("", &["--git-dir", bak_repo, "fsck", "--full"], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", bak_repo, "show", &format!("{}/refs/remotes/origin/feature:sub.txt", ref_pfx)],
                5.0,
            )
            .1,
            "remote-old-v1\n"
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", bak_repo, "rev-parse", &format!("{}/refs/remotes/origin/feature", ref_pfx)],
                5.0,
            )
            .1
            .trim(),
            old_feature_oid
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", bak_repo, "show", &format!("{}/refs/heads/local-wip:sub.txt", ref_pfx)],
                5.0,
            )
            .1,
            "local-branch-edit\n"
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", bak_repo, "rev-parse", &format!("{}/refs/stash", ref_pfx)],
                5.0,
            )
            .1
            .trim(),
            c_stash
        );
        assert_eq!(
            rio::run_git("", &["--git-dir", bak_repo, "show", &format!("{}:sub.txt", c_det)], 5.0).1,
            "detached-reflog-edit\n"
        );

        // 3. Orphaned/deinitialized admin_dir/modules/submod with unpushed commit is preserved losslessly before removal.
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/submod-deinit", &wt2_s], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                &wt2_s,
                &["-c", "protocol.file.allow=always", "submodule", "update", "--init"],
                15.0,
            )
            .0,
            0
        );
        let wt2_admin_dir = unlocked_linked_worktree_admin_dir(&wt2).unwrap();
        let wt2_sub_s = wt2.join("submod").to_string_lossy().into_owned();
        let _ = rio::run_git(&wt2_sub_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt2_sub_s, &["config", "user.name", "Test"], 5.0);
        assert_eq!(rio::run_git(&wt2_sub_s, &["checkout", "-b", "orphan-wip"], 5.0).0, 0);
        fs::write(wt2.join("submod").join("sub.txt"), "orphan-v1\n").unwrap();
        assert_eq!(rio::run_git(&wt2_sub_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt2_sub_s, &["commit", "-m", "orphan unpushed"], 5.0).0, 0);
        let orphan_oid = rio::git_head_oid(&wt2_sub_s);
        assert_eq!(rio::run_git(&wt2_sub_s, &["checkout", "--detach", &c1_oid], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt2_s, &["submodule", "deinit", "-f", "submod"], 10.0).0, 0);
        assert!(!wt2.join("submod").join(".git").exists());
        assert!(wt2_admin_dir.join("modules").join("submod").is_dir());
        fs::write(wt2.join("tracked.txt"), "dirty-wt2\n").unwrap();

        let removed_orphan = safe_remove_worktree(&wt2_s, &repo_s, true);
        assert_eq!(removed_orphan["ok"], json!(true), "{}", removed_orphan);
        assert!(!wt2.exists());
        assert!(!wt2_admin_dir.exists());
        let o_snaps = removed_orphan["submodule_snapshots"].as_array().unwrap();
        assert_eq!(o_snaps.len(), 1, "{}", removed_orphan);
        let o_bak = o_snaps[0]["backup_repo"].as_str().unwrap();
        let o_pfx = o_snaps[0]["ref_prefix"].as_str().unwrap();
        assert_eq!(
            rio::run_git("", &["--git-dir", o_bak, "fsck", "--full"], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", o_bak, "rev-parse", &format!("{}/refs/heads/orphan-wip", o_pfx)],
                5.0,
            )
            .1
            .trim(),
            orphan_oid
        );
        assert_eq!(
            rio::run_git("", &["--git-dir", o_bak, "show", &format!("{}/refs/heads/orphan-wip:sub.txt", o_pfx)], 5.0).1,
            "orphan-v1\n"
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_shallow_nested_standalone_and_orphan_admin_retry() {
        use std::os::windows::fs::OpenOptionsExt;

        let base = make_temp_dir("wguard-anom-7555f123-shallow-retry");
        let _guard = TempDirGuard(base.clone());
        let sub_origin = base.join("sub_origin.git");
        let sub_seed = base.join("sub_seed");
        let inner_origin = base.join("inner_origin.git");
        let inner_seed = base.join("inner_seed");
        let repo = base.join("repo");
        fs::create_dir_all(&sub_origin).unwrap();
        fs::create_dir_all(&sub_seed).unwrap();
        fs::create_dir_all(&inner_origin).unwrap();
        fs::create_dir_all(&inner_seed).unwrap();
        fs::create_dir_all(&repo).unwrap();

        let sub_origin_s = sub_origin.to_string_lossy().into_owned();
        let sub_origin_url = format!("file:///{}", rio::normalize_path(&sub_origin_s));
        let sub_seed_s = sub_seed.to_string_lossy().into_owned();
        let inner_origin_s = inner_origin.to_string_lossy().into_owned();
        let inner_origin_url = format!("file:///{}", rio::normalize_path(&inner_origin_s));
        let inner_seed_s = inner_seed.to_string_lossy().into_owned();
        let repo_s = repo.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&sub_origin_s, &["init", "--bare", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&sub_origin_s, &["config", "uploadpack.allowAnySHA1InWant", "true"], 5.0);
        assert_eq!(rio::run_git(&sub_seed_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.name", "Test"], 5.0);
        fs::write(sub_seed.join("sub.txt"), "s1\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "c1"], 5.0).0, 0);
        fs::write(sub_seed.join("sub.txt"), "s2-pinned\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "c2"], 5.0).0, 0);
        let c2_oid = rio::git_head_oid(&sub_seed_s);
        fs::write(sub_seed.join("sub.txt"), "s3-tip\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "c3"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["remote", "add", "origin", &sub_origin_url], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["push", "-u", "origin", "main"], 10.0).0, 0);

        assert_eq!(rio::run_git(&repo_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("tracked.txt"), "main-base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["-c", "protocol.file.allow=always", "submodule", "add", &sub_origin_url, "submod"],
                15.0,
            )
            .0,
            0
        );
        let main_sub_s = repo.join("submod").to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&main_sub_s, &["checkout", "--detach", &c2_oid], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["add", "submod"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "pin c2"], 5.0).0, 0);

        // A. Shallow `--depth 1` submodule pinned behind origin/main tip removes and backs up cleanly.
        let wt_sh = base.join("wt-shallow");
        let wt_sh_s = wt_sh.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/shallow", &wt_sh_s], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                &wt_sh_s,
                &["-c", "protocol.file.allow=always", "submodule", "update", "--init", "--depth", "1"],
                15.0,
            )
            .0,
            0
        );
        let sh_adm = unlocked_linked_worktree_admin_dir(&wt_sh).unwrap();
        assert!(sh_adm.join("modules").join("submod").join("shallow").is_file());
        fs::write(wt_sh.join("tracked.txt"), "dirty-shallow\n").unwrap();
        let rm_sh = safe_remove_worktree(&wt_sh_s, &repo_s, true);
        assert_eq!(rm_sh["ok"], json!(true), "{}", rm_sh);
        assert!(!wt_sh.exists());
        assert!(!sh_adm.exists());
        let sh_snaps = rm_sh["submodule_snapshots"].as_array().unwrap();
        assert_eq!(sh_snaps.len(), 1, "{}", rm_sh);
        let sh_bak = sh_snaps[0]["backup_repo"].as_str().unwrap();
        let sh_pfx = sh_snaps[0]["ref_prefix"].as_str().unwrap();
        assert_eq!(
            rio::run_git("", &["--git-dir", sh_bak, "fsck", "--full"], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git("", &["--git-dir", sh_bak, "show", &format!("{}/HEAD:sub.txt", sh_pfx)], 5.0).1,
            "s2-pinned\n"
        );

        // B. Standalone `<outer>/.git` dir with deinitialized nested `<outer>/.git/modules/inner` holding unpushed commit.
        assert_eq!(rio::run_git(&inner_origin_s, &["init", "--bare", "-b", "main"], 5.0).0, 0);
        assert_eq!(rio::run_git(&inner_seed_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&inner_seed_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&inner_seed_s, &["config", "user.name", "Test"], 5.0);
        fs::write(inner_seed.join("inner.txt"), "in-v1\n").unwrap();
        assert_eq!(rio::run_git(&inner_seed_s, &["add", "inner.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&inner_seed_s, &["commit", "-m", "in1"], 5.0).0, 0);
        let inner_c1 = rio::git_head_oid(&inner_seed_s);
        assert_eq!(rio::run_git(&inner_seed_s, &["remote", "add", "origin", &inner_origin_url], 5.0).0, 0);
        assert_eq!(rio::run_git(&inner_seed_s, &["push", "-u", "origin", "main"], 10.0).0, 0);

        let wt_nst = base.join("wt-nested");
        let wt_nst_s = wt_nst.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/nested", &wt_nst_s], 10.0).0,
            0
        );
        let outer = wt_nst.join("outer");
        let outer_s = outer.to_string_lossy().into_owned();
        fs::create_dir_all(&outer).unwrap();
        assert_eq!(rio::run_git(&outer_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&outer_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&outer_s, &["config", "user.name", "Test"], 5.0);
        fs::write(outer.join("out.txt"), "out-v1\n").unwrap();
        assert_eq!(rio::run_git(&outer_s, &["add", "out.txt"], 5.0).0, 0);
        assert_eq!(
            rio::run_git(
                &outer_s,
                &["-c", "protocol.file.allow=always", "submodule", "add", &inner_origin_url, "inner"],
                15.0,
            )
            .0,
            0
        );
        assert_eq!(rio::run_git(&outer_s, &["commit", "-m", "outer with inner"], 5.0).0, 0);
        let inner_dir_s = outer.join("inner").to_string_lossy().into_owned();
        let _ = rio::run_git(&inner_dir_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&inner_dir_s, &["config", "user.name", "Test"], 5.0);
        assert_eq!(rio::run_git(&inner_dir_s, &["checkout", "-b", "inner-wip"], 5.0).0, 0);
        fs::write(outer.join("inner").join("inner.txt"), "inner-unpushed\n").unwrap();
        assert_eq!(rio::run_git(&inner_dir_s, &["add", "inner.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&inner_dir_s, &["commit", "-m", "inner unpushed"], 5.0).0, 0);
        let inner_unpushed_oid = rio::git_head_oid(&inner_dir_s);
        assert_eq!(rio::run_git(&inner_dir_s, &["checkout", "--detach", &inner_c1], 5.0).0, 0);
        assert_eq!(rio::run_git(&outer_s, &["submodule", "deinit", "-f", "inner"], 10.0).0, 0);
        assert!(!outer.join("inner").join(".git").exists());
        assert!(outer.join(".git").join("modules").join("inner").is_dir());

        assert_eq!(rio::run_git(&wt_nst_s, &["add", "outer"], 5.0).0, 0);
        fs::write(wt_nst.join("tracked.txt"), "dirty-nested\n").unwrap();
        let rm_nst = safe_remove_worktree(&wt_nst_s, &repo_s, true);
        assert_eq!(rm_nst["ok"], json!(true), "{}", rm_nst);
        assert!(!wt_nst.exists());
        let nst_snaps = rm_nst["submodule_snapshots"].as_array().unwrap();
        assert!(nst_snaps.len() >= 2, "expected outer and inner snapshots: {}", rm_nst);
        let inner_snap = nst_snaps
            .iter()
            .find(|s| s["gitdir"].as_str().unwrap_or("").contains("inner"))
            .expect("expected deinitialized inner module snapshot");
        let in_bak = inner_snap["backup_repo"].as_str().unwrap();
        let in_pfx = inner_snap["ref_prefix"].as_str().unwrap();
        assert_eq!(
            rio::run_git("", &["--git-dir", in_bak, "fsck", "--full"], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", in_bak, "rev-parse", &format!("{}/refs/heads/inner-wip", in_pfx)],
                5.0,
            )
            .1
            .trim(),
            inner_unpushed_oid
        );
        assert_eq!(
            rio::run_git(
                "",
                &["--git-dir", in_bak, "show", &format!("{}/refs/heads/inner-wip:inner.txt", in_pfx)],
                5.0,
            )
            .1,
            "inner-unpushed\n"
        );

        // C. Transient lock on `admin_dir` after `wt_path` removal fails cleanly and succeeds on retry.
        let wt_retry = base.join("wt-retry");
        let wt_retry_s = wt_retry.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/retry", &wt_retry_s], 10.0).0,
            0
        );
        fs::write(wt_retry.join("tracked.txt"), "dirty-retry\n").unwrap();
        let retry_adm = unlocked_linked_worktree_admin_dir(&wt_retry).unwrap();
        let lock_file = retry_adm.join("cwg_test_lock.tmp");
        fs::write(&lock_file, b"lock").unwrap();
        {
            let _held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&lock_file)
                .unwrap();
            let first = safe_remove_worktree(&wt_retry_s, &repo_s, true);
            assert_eq!(first["ok"], json!(false), "{}", first);
            assert_eq!(first["worktree_removed"], json!(true), "{}", first);
            assert!(!wt_retry.exists());
            assert!(retry_adm.exists());
        }
        let retry = safe_remove_worktree(&wt_retry_s, &repo_s, true);
        assert_eq!(retry["ok"], json!(true), "{}", retry);
        assert_eq!(retry["already_absent"], json!(true), "{}", retry);
        assert_eq!(retry["admin_dir_cleaned"], json!(true), "{}", retry);
        assert!(!retry_adm.exists(), "admin_dir should be cleaned on retry: {}", retry);
        let (_, wt_list2, _) = rio::run_git(&repo_s, &["worktree", "list", "--porcelain"], 5.0);
        assert!(!wt_list2.contains("wt-retry"), "{}", wt_list2);
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_long_name_refs_orphan_preserve_retry_no_repo_and_cyrillic() {
        use std::os::windows::fs::OpenOptionsExt;

        struct StackHomeEnvGuard(Option<std::ffi::OsString>);
        impl Drop for StackHomeEnvGuard {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => env::set_var("CARBON_STACK_HOME", v),
                    None => env::remove_var("CARBON_STACK_HOME"),
                }
            }
        }
        struct ClearReadonlyGuard(PathBuf);
        impl Drop for ClearReadonlyGuard {
            fn drop(&mut self) {
                let mut stack = vec![self.0.clone()];
                while let Some(dir) = stack.pop() {
                    let Ok(rd) = fs::read_dir(&dir) else { continue };
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if let Ok(m) = fs::symlink_metadata(&p) {
                            if m.is_dir() && !m.file_type().is_symlink() {
                                stack.push(p);
                            } else if m.is_file() && m.permissions().readonly() {
                                if let Ok((f, _, attrs)) =
                                    win32_sqlite::open_exclusive_plain_file_for_delete(&p)
                                {
                                    let _ = win32_sqlite::mark_open_file_for_delete(&f, attrs);
                                }
                            }
                        }
                    }
                }
            }
        }

        let _env_lock = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = make_temp_dir("wguard-anom-7555f123-r3");
        let _guard = TempDirGuard(base.clone());
        let _ro_guard = ClearReadonlyGuard(base.clone());
        let _home_guard = StackHomeEnvGuard(env::var_os("CARBON_STACK_HOME"));
        let stack_home = base.join("stack_home");
        fs::create_dir_all(&stack_home).unwrap();
        env::set_var("CARBON_STACK_HOME", &stack_home);

        // Finding 5: UTF-8 byte-boundary check on Cyrillic submodule paths must never panic.
        let wt_u = Path::new(r"C:\src\wt");
        let adm_u = Path::new(r"C:\src\app01\.git\worktrees\wt");
        let sub_cyr = Path::new(r"C:\src\wt\библиотекакомпонентов\.git");
        let prefix_len = "c:/src/app01/.git/worktrees/wt/".len();
        let sub_norm = rio::normalize_path(&sub_cyr.to_string_lossy());
        assert!(!sub_norm.is_char_boundary(prefix_len), "test requires mid-UTF-8 prefix length");
        assert_eq!(
            relative_gitdir_label(sub_cyr, wt_u, adm_u),
            "библиотекакомпонентов/.git"
        );

        let sub_origin = base.join("sub_origin.git");
        let sub_seed = base.join("sub_seed");
        let repo = base.join("repo");
        fs::create_dir_all(&sub_origin).unwrap();
        fs::create_dir_all(&sub_seed).unwrap();
        fs::create_dir_all(&repo).unwrap();

        let sub_origin_s = sub_origin.to_string_lossy().into_owned();
        let sub_origin_url = format!("file:///{}", rio::normalize_path(&sub_origin_s));
        let sub_seed_s = sub_seed.to_string_lossy().into_owned();
        let repo_s = repo.to_string_lossy().into_owned();

        assert_eq!(rio::run_git(&sub_origin_s, &["init", "--bare", "-b", "main"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&sub_seed_s, &["config", "user.name", "Test"], 5.0);
        fs::write(sub_seed.join("sub.txt"), "s1\n").unwrap();
        assert_eq!(rio::run_git(&sub_seed_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["commit", "-m", "s1"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["remote", "add", "origin", &sub_origin_url], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_seed_s, &["push", "-u", "origin", "main"], 10.0).0, 0);

        assert_eq!(rio::run_git(&repo_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("tracked.txt"), "base\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "tracked.txt"], 5.0).0, 0);
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["-c", "protocol.file.allow=always", "submodule", "add", &sub_origin_url, "submod"],
                15.0,
            )
            .0,
            0
        );
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init with submod"], 5.0).0, 0);
        let base_oid = rio::git_head_oid(&repo_s);

        // Finding 5 end-to-end: dirty worktree containing a Cyrillic standalone submodule gitdir removes cleanly.
        let wt_cyr = base.join("wt-cyr");
        let wt_cyr_s = wt_cyr.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_cyr_s, &base_oid], 10.0).0,
            0
        );
        let sub_cyr_dir = wt_cyr.join("библиотекакомпонентов");
        fs::create_dir_all(&sub_cyr_dir).unwrap();
        let sub_cyr_s = sub_cyr_dir.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&sub_cyr_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&sub_cyr_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&sub_cyr_s, &["config", "user.name", "Test"], 5.0);
        fs::write(sub_cyr_dir.join("mod.txt"), "cyrillic-v1\n").unwrap();
        assert_eq!(rio::run_git(&sub_cyr_s, &["add", "mod.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sub_cyr_s, &["commit", "-m", "cyrillic commit"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_cyr_s, &["add", "библиотекакомпонентов"], 5.0).0, 0);
        fs::write(wt_cyr.join("tracked.txt"), "dirty-cyr\n").unwrap();
        let rm_cyr = safe_remove_worktree(&wt_cyr_s, &repo_s, true);
        assert_eq!(rm_cyr["ok"], json!(true), "{}", rm_cyr);
        assert!(!wt_cyr.exists());
        let cyr_snaps = rm_cyr["submodule_snapshots"].as_array().unwrap();
        assert_eq!(cyr_snaps.len(), 1, "{}", rm_cyr);
        assert!(
            cyr_snaps[0]["gitdir"]
                .as_str()
                .unwrap_or("")
                .contains("библиотекакомпонентов"),
            "{}",
            rm_cyr
        );
        let cyr_bak = cyr_snaps[0]["backup_repo"].as_str().unwrap();
        let cyr_pfx = cyr_snaps[0]["ref_prefix"].as_str().unwrap();
        assert_eq!(rio::run_git("", &["--git-dir", cyr_bak, "fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git("", &["--git-dir", cyr_bak, "show", &format!("{}/HEAD:mod.txt", cyr_pfx)], 5.0).1,
            "cyrillic-v1\n"
        );

        // Finding 1: Repeated removal at the same >49-char worktree path keeps both submodule & worktree refs distinct across `git gc --prune=now`.
        let long_name = "wt-very-long-worktree-name-exceeding-forty-nine-chars-01";
        assert!(long_name.len() > 49);
        let wt_long = base.join(long_name);
        let wt_long_s = wt_long.to_string_lossy().into_owned();

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_long_s, &base_oid], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(&wt_long_s, &["-c", "protocol.file.allow=always", "submodule", "update", "--init"], 15.0).0,
            0
        );
        let wt_sub_s = wt_long.join("submod").to_string_lossy().into_owned();
        let _ = rio::run_git(&wt_sub_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_sub_s, &["config", "user.name", "Test"], 5.0);
        fs::write(wt_long.join("submod").join("sub.txt"), "c1-unique\n").unwrap();
        assert_eq!(rio::run_git(&wt_sub_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_sub_s, &["commit", "-m", "c1"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_long_s, &["add", "submod"], 5.0).0, 0);
        fs::write(wt_long.join("tracked.txt"), "dirty-long-1\n").unwrap();
        let rm_long_1 = safe_remove_worktree(&wt_long_s, &repo_s, true);
        assert_eq!(rm_long_1["ok"], json!(true), "{}", rm_long_1);
        let s1 = &rm_long_1["submodule_snapshots"].as_array().unwrap()[0];
        let bak_long = s1["backup_repo"].as_str().unwrap().to_string();
        let pfx_long_1 = s1["ref_prefix"].as_str().unwrap().to_string();
        let wip_long_1 = rm_long_1["snapshot"]["ref"].as_str().unwrap().to_string();

        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_long_s, &base_oid], 10.0).0,
            0
        );
        assert_eq!(
            rio::run_git(&wt_long_s, &["-c", "protocol.file.allow=always", "submodule", "update", "--init"], 15.0).0,
            0
        );
        let _ = rio::run_git(&wt_sub_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_sub_s, &["config", "user.name", "Test"], 5.0);
        fs::write(wt_long.join("submod").join("sub.txt"), "c2-unique\n").unwrap();
        assert_eq!(rio::run_git(&wt_sub_s, &["add", "sub.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_sub_s, &["commit", "-m", "c2"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_long_s, &["add", "submod"], 5.0).0, 0);
        fs::write(wt_long.join("tracked.txt"), "dirty-long-2\n").unwrap();
        let rm_long_2 = safe_remove_worktree(&wt_long_s, &repo_s, true);
        assert_eq!(rm_long_2["ok"], json!(true), "{}", rm_long_2);
        let s2 = &rm_long_2["submodule_snapshots"].as_array().unwrap()[0];
        assert_eq!(s2["backup_repo"].as_str().unwrap(), bak_long);
        let pfx_long_2 = s2["ref_prefix"].as_str().unwrap().to_string();
        let wip_long_2 = rm_long_2["snapshot"]["ref"].as_str().unwrap().to_string();

        assert_ne!(pfx_long_1, pfx_long_2, "submodule ref_prefix collided on long name");
        assert_ne!(wip_long_1, wip_long_2, "main repo wip ref collided on long name");
        assert_eq!(rio::run_git("", &["--git-dir", &bak_long, "gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git("", &["--git-dir", &bak_long, "fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git("", &["--git-dir", &bak_long, "show", &format!("{}/HEAD:sub.txt", pfx_long_1)], 5.0).1,
            "c1-unique\n"
        );
        assert_eq!(
            rio::run_git("", &["--git-dir", &bak_long, "show", &format!("{}/HEAD:sub.txt", pfx_long_2)], 5.0).1,
            "c2-unique\n"
        );

        // Finding 2: Explorer-deleted detached-HEAD worktree preserves HEAD, logs/HEAD reflog commits, and staged index before orphan cleanup.
        let wt_expl = base.join("wt-explorer-deleted");
        let wt_expl_s = wt_expl.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_expl_s, &base_oid], 10.0).0,
            0
        );
        let _ = rio::run_git(&wt_expl_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_expl_s, &["config", "user.name", "Test"], 5.0);
        fs::write(wt_expl.join("reflog.txt"), "reflog-only\n").unwrap();
        assert_eq!(rio::run_git(&wt_expl_s, &["add", "reflog.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_expl_s, &["commit", "-m", "reflog commit"], 5.0).0, 0);
        let reflog_oid = rio::git_head_oid(&wt_expl_s);
        fs::write(wt_expl.join("reflog.txt"), "detached-c1\n").unwrap();
        assert_eq!(rio::run_git(&wt_expl_s, &["add", "reflog.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_expl_s, &["commit", "--amend", "-m", "detached c1"], 5.0).0, 0);
        let det_oid = rio::git_head_oid(&wt_expl_s);
        assert_ne!(reflog_oid, det_oid);
        fs::write(wt_expl.join("staged_only.txt"), "staged-in-index\n").unwrap();
        assert_eq!(rio::run_git(&wt_expl_s, &["add", "staged_only.txt"], 5.0).0, 0);

        let adm_expl = unlocked_linked_worktree_admin_dir(&wt_expl).unwrap();
        fs::remove_dir_all(&wt_expl).unwrap();
        assert!(!wt_expl.exists());
        assert!(adm_expl.exists());

        let ref_no_snap = safe_remove_worktree(&wt_expl_s, &repo_s, false);
        assert_eq!(ref_no_snap["ok"], json!(false), "{}", ref_no_snap);
        assert!(
            ref_no_snap["error"]
                .as_str()
                .unwrap_or("")
                .contains("orphan_worktree_unpreserved_refused"),
            "{}",
            ref_no_snap
        );
        assert!(adm_expl.exists());

        let ok_orph = safe_remove_worktree(&wt_expl_s, &repo_s, true);
        assert_eq!(ok_orph["ok"], json!(true), "{}", ok_orph);
        assert_eq!(ok_orph["admin_dir_cleaned"], json!(true), "{}", ok_orph);
        assert!(!adm_expl.exists(), "{}", ok_orph);
        let oph_pfx = ok_orph["orphan_worktree_snapshot"]["ref_prefix"]
            .as_str()
            .expect("orphan_worktree_snapshot ref_prefix")
            .to_string();

        assert_eq!(rio::run_git(&repo_s, &["gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/HEAD", oph_pfx)], 5.0)
                .1
                .trim(),
            det_oid
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}/HEAD:reflog.txt", oph_pfx)], 5.0).1,
            "detached-c1\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}/staged:staged_only.txt", oph_pfx)], 5.0).1,
            "staged-in-index\n"
        );
        let (_, rl_refs_out, _) = rio::run_git(
            &repo_s,
            &["for-each-ref", "--format=%(objectname)", &format!("{}/reflog/", oph_pfx)],
            5.0,
        );
        assert!(
            rl_refs_out.lines().any(|l| l.trim() == reflog_oid),
            "missing reflog_oid {} in {}",
            reflog_oid,
            rl_refs_out
        );

        // Finding 3A: Dirty adjacent worktree outside repo parent recovers admin_dir on retry WITHOUT `--repo` via breadcrumb.
        let wt_adj = base.join("wt-adjacent");
        let wt_adj_s = wt_adj.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/adjacent", &wt_adj_s], 10.0).0,
            0
        );
        fs::write(wt_adj.join("tracked.txt"), "dirty-adjacent\n").unwrap();
        let adj_adm = unlocked_linked_worktree_admin_dir(&wt_adj).unwrap();
        let adj_lock = adj_adm.join("cwg_test_lock.tmp");
        fs::write(&adj_lock, b"lock").unwrap();
        {
            let _held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&adj_lock)
                .unwrap();
            let first = safe_remove_worktree(&wt_adj_s, "", true);
            assert_eq!(first["ok"], json!(false), "{}", first);
            assert_eq!(first["worktree_removed"], json!(true), "{}", first);
            assert!(!wt_adj.exists());
            assert!(adj_adm.exists());
        }
        let retry_adj = safe_remove_worktree(&wt_adj_s, "", true);
        assert_eq!(retry_adj["ok"], json!(true), "{}", retry_adj);
        assert_eq!(retry_adj["already_absent"], json!(true), "{}", retry_adj);
        assert_eq!(retry_adj["admin_dir_cleaned"], json!(true), "{}", retry_adj);
        assert_eq!(retry_adj["admin_dir_checked"], json!(true), "{}", retry_adj);
        assert!(!adj_adm.exists(), "{}", retry_adj);
        let (_, wt_list_adj, _) = rio::run_git(&repo_s, &["worktree", "list", "--porcelain"], 5.0);
        assert!(!wt_list_adj.contains("wt-adjacent"), "{}", wt_list_adj);

        // Finding 3B: Clean adjacent worktree with `snapshot_dirty = false` and locked `admin_dir` recovers or fails cleanly without stale breadcrumbs.
        let wt_adj_clean = base.join("wt-adj-clean");
        let wt_adj_clean_s = wt_adj_clean.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_adj_clean_s, &base_oid], 10.0).0,
            0
        );
        let clean_adm = unlocked_linked_worktree_admin_dir(&wt_adj_clean).unwrap();
        let clean_lock = clean_adm.join("aaa_lock.tmp");
        fs::write(&clean_lock, b"lock").unwrap();
        let clean_removed_on_first = {
            let _held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&clean_lock)
                .unwrap();
            let first_clean = safe_remove_worktree(&wt_adj_clean_s, "", false);
            assert_eq!(first_clean["ok"], json!(false), "{}", first_clean);
            first_clean["worktree_removed"] == json!(true)
        };
        if clean_removed_on_first {
            assert!(!wt_adj_clean.exists());
            assert!(clean_adm.exists());
            let retry_clean = safe_remove_worktree(&wt_adj_clean_s, "", false);
            assert_eq!(retry_clean["ok"], json!(true), "{}", retry_clean);
            assert_eq!(retry_clean["already_absent"], json!(true), "{}", retry_clean);
            assert_eq!(retry_clean["admin_dir_cleaned"], json!(true), "{}", retry_clean);
            assert_eq!(retry_clean["admin_dir_checked"], json!(true), "{}", retry_clean);
            assert!(!clean_adm.exists(), "{}", retry_clean);
        } else {
            assert!(!pending_admin_breadcrumb_path(&wt_adj_clean).exists());
            let fp_clean = capture_admin_state_fingerprint(&clean_adm).unwrap();
            let common_git = resolve_worktree_common_git_dir(&clean_adm, &wt_adj_clean).unwrap();
            save_pending_admin_breadcrumb(
                &wt_adj_clean,
                &clean_adm,
                &common_git,
                false,
                &fp_clean,
                false,
            );
            fs::remove_dir_all(&wt_adj_clean).unwrap();
            let retry_clean = safe_remove_worktree(&wt_adj_clean_s, "", false);
            assert_eq!(retry_clean["ok"], json!(true), "{}", retry_clean);
            assert_eq!(retry_clean["admin_dir_cleaned"], json!(true), "{}", retry_clean);
            assert_eq!(retry_clean["admin_dir_checked"], json!(true), "{}", retry_clean);
            assert!(!clean_adm.exists(), "{}", retry_clean);
        }

        // Finding 3C: Unknown nonexistent worktree outside Git without `--repo` explicitly reports `admin_dir_checked: false`.
        let unknown_wt = base.join("never-existed-wt");
        let unknown_res = safe_remove_worktree(&unknown_wt.to_string_lossy(), "", true);
        assert_eq!(unknown_res["ok"], json!(true), "{}", unknown_res);
        assert_eq!(unknown_res["already_absent"], json!(true), "{}", unknown_res);
        assert_eq!(unknown_res["admin_dir_checked"], json!(false), "{}", unknown_res);
    }

    #[cfg(windows)]
    struct StackHomeEnvGuard(Option<std::ffi::OsString>);

    #[cfg(windows)]
    impl Drop for StackHomeEnvGuard {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => env::set_var("CARBON_STACK_HOME", v),
                None => env::remove_var("CARBON_STACK_HOME"),
            }
        }
    }

    #[cfg(windows)]
    struct ClearReadonlyGuard(PathBuf);

    #[cfg(windows)]
    impl Drop for ClearReadonlyGuard {
        fn drop(&mut self) {
            let mut stack = vec![self.0.clone()];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else { continue };
                for ent in rd.flatten() {
                    let p = ent.path();
                    if let Ok(m) = fs::symlink_metadata(&p) {
                        if m.is_dir() && !m.file_type().is_symlink() {
                            stack.push(p);
                        } else if m.is_file() && m.permissions().readonly() {
                            if let Ok((f, _, attrs)) =
                                win32_sqlite::open_exclusive_plain_file_for_delete(&p)
                            {
                                let _ = win32_sqlite::mark_open_file_for_delete(&f, attrs);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_autostash_in_progress_op_and_locked_admin_dir_handle() {
        use std::os::windows::fs::OpenOptionsExt;

        let _env_lock = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = make_temp_dir("wguard-anom-7555f123-r4");
        let _guard = TempDirGuard(base.clone());
        let _ro_guard = ClearReadonlyGuard(base.clone());
        let _home_guard = StackHomeEnvGuard(env::var_os("CARBON_STACK_HOME"));
        let stack_home = base.join("stack_home");
        fs::create_dir_all(&stack_home).unwrap();
        env::set_var("CARBON_STACK_HOME", &stack_home);

        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&repo_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("conflict.txt"), "base-c\n").unwrap();
        fs::write(repo.join("other.txt"), "base-other\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "conflict.txt", "other.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "base"], 5.0).0, 0);
        let base_oid = rio::git_head_oid(&repo_s);

        fs::write(repo.join("conflict.txt"), "main-side\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "conflict.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main change"], 5.0).0, 0);

        // 1A. `git merge --autostash` conflict + per-worktree ref + Explorer delete preserves MERGE_AUTOSTASH & wtref across `git gc --prune=now`.
        let wt_as = base.join("wt-autostash");
        let wt_as_s = wt_as.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/autostash", &wt_as_s, &base_oid], 10.0).0,
            0
        );
        let _ = rio::run_git(&wt_as_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&wt_as_s, &["config", "user.name", "Test"], 5.0);
        fs::write(wt_as.join("conflict.txt"), "wt-side\n").unwrap();
        assert_eq!(rio::run_git(&wt_as_s, &["add", "conflict.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_as_s, &["commit", "-m", "wt change"], 5.0).0, 0);
        let wt_as_head = rio::git_head_oid(&wt_as_s);
        assert_eq!(
            rio::run_git(&wt_as_s, &["update-ref", "refs/worktree/local-pin", &wt_as_head], 5.0).0,
            0
        );
        fs::write(wt_as.join("other.txt"), "autostash-local-edit\n").unwrap();
        let (rc_merge, _, _) = rio::run_git(&wt_as_s, &["merge", "--autostash", "main"], 10.0);
        assert_ne!(rc_merge, 0, "expected conflicted merge --autostash");

        let adm_as = unlocked_linked_worktree_admin_dir(&wt_as).unwrap();
        assert!(adm_as.join("MERGE_AUTOSTASH").is_file(), "expected MERGE_AUTOSTASH file");
        let autostash_oid = fs::read_to_string(adm_as.join("MERGE_AUTOSTASH"))
            .unwrap()
            .trim()
            .to_string();
        assert!(crate::cwg_common::is_git_oid(&autostash_oid), "{}", autostash_oid);

        fs::remove_dir_all(&wt_as).unwrap();
        assert!(!wt_as.exists());
        let rm_as = safe_remove_worktree(&wt_as_s, &repo_s, true);
        assert_eq!(rm_as["ok"], json!(true), "{}", rm_as);
        assert_eq!(rm_as["admin_dir_cleaned"], json!(true), "{}", rm_as);
        assert!(!adm_as.exists(), "{}", rm_as);
        let as_pfx = rm_as["orphan_worktree_snapshot"]["ref_prefix"]
            .as_str()
            .expect("orphan_worktree_snapshot ref_prefix")
            .to_string();

        assert_eq!(rio::run_git(&repo_s, &["gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/pseudo/MERGE_AUTOSTASH", as_pfx)], 5.0)
                .1
                .trim(),
            autostash_oid
        );
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["show", &format!("{}/pseudo/MERGE_AUTOSTASH:other.txt", as_pfx)],
                5.0,
            )
            .1,
            "autostash-local-edit\n"
        );
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["show", &format!("{}/conflicts:stage2/conflict.txt", as_pfx)],
                5.0,
            )
            .1,
            "wt-side\n"
        );
        assert_eq!(
            rio::run_git(
                &repo_s,
                &["rev-parse", &format!("{}/wtref/refs/worktree/local-pin", as_pfx)],
                5.0,
            )
            .1
            .trim(),
            wt_as_head
        );

        // 1B. Unpreserved `rebase-merge` op directory in orphan admin_dir refuses cleanup fail-closed.
        let wt_rb = base.join("wt-rebase-op");
        let wt_rb_s = wt_rb.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_rb_s, &base_oid], 10.0).0,
            0
        );
        let adm_rb = unlocked_linked_worktree_admin_dir(&wt_rb).unwrap();
        let rb_dir = adm_rb.join("rebase-merge");
        fs::create_dir_all(&rb_dir).unwrap();
        fs::write(rb_dir.join("autostash"), format!("{}\n", base_oid)).unwrap();
        fs::remove_dir_all(&wt_rb).unwrap();
        let ref_rb = safe_remove_worktree(&wt_rb_s, &repo_s, true);
        assert_eq!(ref_rb["ok"], json!(false), "{}", ref_rb);
        assert!(
            ref_rb["error"]
                .as_str()
                .unwrap_or("")
                .contains("orphan_admin_in_progress_op_refused"),
            "{}",
            ref_rb
        );
        assert!(adm_rb.exists(), "admin_dir with rebase-merge must remain intact");

        // 2. Directory handle lock on `adm` itself unlinks `adm/gitdir`, fails closed on retries while locked (with and without `--repo`), rejects unexpected file, then cleans empty dir shell on retry without `--repo`.
        let wt_dl = base.join("wt-dirlock");
        let wt_dl_s = wt_dl.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "-b", "wt/dirlock", &wt_dl_s, &base_oid], 10.0).0,
            0
        );
        fs::write(wt_dl.join("other.txt"), "dirty-dirlock\n").unwrap();
        let adm_dl = unlocked_linked_worktree_admin_dir(&wt_dl).unwrap();
        {
            // FILE_FLAG_BACKUP_SEMANTICS = 0x02000000; share READ|WRITE (1|2) without DELETE (4).
            let _held_dir = fs::OpenOptions::new()
                .read(true)
                .share_mode(1 | 2)
                .custom_flags(0x0200_0000)
                .open(&adm_dl)
                .unwrap();

            let first = safe_remove_worktree(&wt_dl_s, "", true);
            assert_eq!(first["ok"], json!(false), "{}", first);
            assert_eq!(first["worktree_removed"], json!(true), "{}", first);
            assert!(!wt_dl.exists());
            assert!(adm_dl.exists(), "locked adm directory handle should still exist");
            assert!(
                !adm_dl.join("gitdir").exists(),
                "expected gitdir file unlinked before dir removal failure"
            );

            let retry_locked_no_repo = safe_remove_worktree(&wt_dl_s, "", true);
            assert_eq!(retry_locked_no_repo["ok"], json!(false), "{}", retry_locked_no_repo);
            assert!(adm_dl.exists(), "{}", retry_locked_no_repo);

            let retry_locked_with_repo = safe_remove_worktree(&wt_dl_s, &repo_s, true);
            assert_eq!(retry_locked_with_repo["ok"], json!(false), "{}", retry_locked_with_repo);
            assert!(adm_dl.exists(), "{}", retry_locked_with_repo);
            assert!(
                pending_admin_breadcrumb_path(&wt_dl).is_file(),
                "with --repo locked retry must NOT erase pending breadcrumb"
            );
        }

        let stray_file = adm_dl.join("stray_unexpected.txt");
        fs::write(&stray_file, b"unexpected").unwrap();
        let ref_stray = safe_remove_worktree(&wt_dl_s, "", true);
        assert_eq!(ref_stray["ok"], json!(false), "{}", ref_stray);
        assert!(
            ref_stray["error"]
                .as_str()
                .unwrap_or("")
                .contains("orphan_partial_admin_unexpected_entry"),
            "{}",
            ref_stray
        );
        assert!(adm_dl.exists(), "{}", ref_stray);
        fs::remove_file(&stray_file).unwrap();

        let retry_unlocked = safe_remove_worktree(&wt_dl_s, "", true);
        assert_eq!(retry_unlocked["ok"], json!(true), "{}", retry_unlocked);
        assert_eq!(retry_unlocked["already_absent"], json!(true), "{}", retry_unlocked);
        assert_eq!(retry_unlocked["admin_dir_cleaned"], json!(true), "{}", retry_unlocked);
        assert_eq!(retry_unlocked["admin_dir_checked"], json!(true), "{}", retry_unlocked);
        assert!(!adm_dl.exists(), "{}", retry_unlocked);
        assert!(!pending_admin_breadcrumb_path(&wt_dl).exists());
        let (_, wt_list_dl, _) = rio::run_git(&repo_s, &["worktree", "list", "--porcelain"], 5.0);
        assert!(!wt_list_dl.contains("wt-dirlock"), "{}", wt_list_dl);
    }

    #[test]
    #[cfg(windows)]
    fn test_anom_7555f123_reftable_autostash_reflog_and_fetch_head_preserved() {
        let _env_lock = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = make_temp_dir("wguard-anom-7555f123-reftable");
        let _guard = TempDirGuard(base.clone());
        let _ro_guard = ClearReadonlyGuard(base.clone());
        let _home_guard = StackHomeEnvGuard(env::var_os("CARBON_STACK_HOME"));
        let stack_home = base.join("stack_home");
        fs::create_dir_all(&stack_home).unwrap();
        env::set_var("CARBON_STACK_HOME", &stack_home);

        let make_old_oid_reflog_commit =
            |wt_dir: &Path, wt_s: &str, file: &str, body: &str, msg: &str, reset_to: &str| -> String {
                fs::write(wt_dir.join(file), body).unwrap();
                assert_eq!(rio::run_git(wt_s, &["add", file], 5.0).0, 0);
                assert_eq!(rio::run_git(wt_s, &["commit", "-m", msg], 5.0).0, 0);
                let c_old = rio::git_head_oid(wt_s);
                assert_ne!(c_old, reset_to);
                assert_eq!(rio::run_git(wt_s, &["reset", "--hard", reset_to], 5.0).0, 0);
                assert_eq!(rio::run_git(wt_s, &["reflog", "delete", "HEAD@{1}"], 5.0).0, 0);
                let (_, log_g_out, _) =
                    rio::run_git(wt_s, &["log", "-g", "--format=%H", "HEAD", "--"], 5.0);
                assert!(
                    !log_g_out.contains(&c_old),
                    "old_oid commit {} must not appear in log -g new OIDs: {}",
                    c_old,
                    log_g_out
                );
                c_old
            };

        // 1. `reftable` repo + linked worktree: `MERGE_AUTOSTASH` (stored only in binary reftable),
        //    `HEAD` reflog-only amended commit `C_reflog`, `refs/worktree/rt-pin`, and `FETCH_HEAD`
        //    all survive Explorer deletion + `safe_remove_worktree` + `git gc --prune=now`.
        let remote = base.join("remote");
        fs::create_dir_all(&remote).unwrap();
        let remote_s = remote.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&remote_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&remote_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&remote_s, &["config", "user.name", "Test"], 5.0);
        fs::write(remote.join("fetched.txt"), "fetched-only\n").unwrap();
        assert_eq!(rio::run_git(&remote_s, &["add", "fetched.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&remote_s, &["commit", "-m", "remote fetch commit"], 5.0).0, 0);
        let c_fetch = rio::git_head_oid(&remote_s);

        let repo = base.join("repo-reftable");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["init", "--ref-format=reftable", "-b", "main"], 5.0).0,
            0
        );
        let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo.join("conflict.txt"), "base-c\n").unwrap();
        fs::write(repo.join("other.txt"), "base-other\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "conflict.txt", "other.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "base"], 5.0).0, 0);
        let base_oid = rio::git_head_oid(&repo_s);

        fs::write(repo.join("conflict.txt"), "main-side\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "conflict.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main change"], 5.0).0, 0);
        let main_tip = rio::git_head_oid(&repo_s);

        // Shared `main` reflog-only commits + sibling worktree commit to verify strict worktree scoping
        // and overlapping reflog preservation (commit present in both `main` reflog and `wt` reflog).
        fs::write(repo.join("shared_reflog.txt"), "shared-main-and-wt\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "shared_reflog.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "shared reflog commit"], 5.0).0, 0);
        let c_shared_reflog = rio::git_head_oid(&repo_s);
        assert_eq!(rio::run_git(&repo_s, &["reset", "--hard", &main_tip], 5.0).0, 0);

        fs::write(repo.join("main_reflog.txt"), "main-reflog-only\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "main_reflog.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "main reflog only"], 5.0).0, 0);
        let c_main_reflog = rio::git_head_oid(&repo_s);
        assert_eq!(rio::run_git(&repo_s, &["reset", "--hard", &main_tip], 5.0).0, 0);

        let wt_other = base.join("wt-reftable-other");
        let wt_other_s = wt_other.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_other_s, &base_oid], 10.0).0,
            0
        );
        fs::write(wt_other.join("other_wt.txt"), "sibling-wt\n").unwrap();
        assert_eq!(rio::run_git(&wt_other_s, &["add", "other_wt.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_other_s, &["commit", "-m", "other wt commit"], 5.0).0, 0);
        let c_other = rio::git_head_oid(&wt_other_s);

        let wt = base.join("wt-reftable");
        let wt_s = wt.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_s, &base_oid], 10.0).0,
            0
        );
        fs::write(wt.join("conflict.txt"), "wt-side\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "conflict.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["commit", "-m", "wt change"], 5.0).0, 0);
        let c_wt1 = rio::git_head_oid(&wt_s);

        // Shared commit recorded in `wt` `old_oid` while also residing in `main`'s expiring reflog.
        assert_eq!(rio::run_git(&wt_s, &["reset", "--hard", &c_shared_reflog], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["reset", "--hard", &c_wt1], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["reflog", "delete", "HEAD@{1}"], 5.0).0, 0);

        // Commit kept ONLY in `old_oid` of a reset reflog entry (`log -g --format=%H` omits it).
        let c_old_only = make_old_oid_reflog_commit(
            &wt,
            &wt_s,
            "old_only.txt",
            "only-in-old-oid\n",
            "old_oid only",
            &c_wt1,
        );
        let (_, log_g_out, _) = rio::run_git(&wt_s, &["log", "-g", "--format=%H", "HEAD", "--"], 5.0);
        assert!(
            !log_g_out.contains(&c_shared_reflog),
            "c_shared_reflog {} must not appear in log -g new OIDs: {}",
            c_shared_reflog,
            log_g_out
        );

        fs::write(wt.join("notes.txt"), "v1\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "notes.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["commit", "-m", "reflog initial"], 5.0).0, 0);
        fs::write(wt.join("notes.txt"), "v2-amended\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "notes.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&wt_s, &["commit", "--amend", "-m", "reflog amended"], 5.0).0, 0);
        let c_reflog = rio::git_head_oid(&wt_s);
        assert_ne!(c_reflog, c_wt1);
        assert_eq!(rio::run_git(&wt_s, &["reset", "--hard", &c_wt1], 5.0).0, 0);

        assert_eq!(
            rio::run_git(&wt_s, &["update-ref", "refs/worktree/rt-pin", &c_wt1], 5.0).0,
            0
        );
        // Raw tree & blob reflogs whose `old_oid` is reachable ONLY via reflog (non-commit objects).
        fs::write(wt.join("tree_old.txt"), "tree-old-only\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "tree_old.txt"], 5.0).0, 0);
        let (rc_to, out_to, _) = rio::run_git(&wt_s, &["write-tree"], 5.0);
        assert_eq!(rc_to, 0);
        let tree_old = out_to.trim().to_string();
        fs::write(wt.join("tree_new.txt"), "tree-new-only\n").unwrap();
        assert_eq!(rio::run_git(&wt_s, &["add", "tree_new.txt"], 5.0).0, 0);
        let (rc_tn, out_tn, _) = rio::run_git(&wt_s, &["write-tree"], 5.0);
        assert_eq!(rc_tn, 0);
        let tree_new = out_tn.trim().to_string();
        assert_eq!(rio::run_git(&wt_s, &["read-tree", "HEAD"], 5.0).0, 0);
        fs::remove_file(wt.join("tree_old.txt")).unwrap();
        fs::remove_file(wt.join("tree_new.txt")).unwrap();
        assert_eq!(
            rio::run_git(&wt_s, &["update-ref", "--create-reflog", "refs/worktree/tree-snap", &tree_old], 5.0).0,
            0
        );
        assert_eq!(
            rio::run_git(&wt_s, &["update-ref", "--create-reflog", "refs/worktree/tree-snap", &tree_new], 5.0).0,
            0
        );
        assert_eq!(rio::run_git(&wt_s, &["reflog", "delete", "refs/worktree/tree-snap@{1}"], 5.0).0, 0);

        let (rc_bo, out_bo, _) =
            rio::run_git_raw(&wt_s, &["hash-object", "-w", "--stdin"], 5.0, Some(b"blob-old-only\n"), &[]);
        assert_eq!(rc_bo, 0);
        let blob_old = String::from_utf8_lossy(&out_bo).trim().to_string();
        let (rc_bn, out_bn, _) =
            rio::run_git_raw(&wt_s, &["hash-object", "-w", "--stdin"], 5.0, Some(b"blob-new-only\n"), &[]);
        assert_eq!(rc_bn, 0);
        let blob_new = String::from_utf8_lossy(&out_bn).trim().to_string();
        assert_eq!(
            rio::run_git(&wt_s, &["update-ref", "--create-reflog", "refs/worktree/blob-snap", &blob_old], 5.0).0,
            0
        );
        assert_eq!(
            rio::run_git(&wt_s, &["update-ref", "--create-reflog", "refs/worktree/blob-snap", &blob_new], 5.0).0,
            0
        );
        assert_eq!(rio::run_git(&wt_s, &["reflog", "delete", "refs/worktree/blob-snap@{1}"], 5.0).0, 0);

        // Multi-block indexed `'g'` log sequence: 95 long-message ref updates in one `--stdin` transaction
        // span >=4 reftable `'g'` blocks and produce a real `'i'` log index (`log_index_pos > 0`).
        let (rc_mb1, out_mb1, _) = rio::run_git_raw(
            &wt_s,
            &["hash-object", "-w", "--stdin"],
            5.0,
            Some(b"multi-block-first-blob\n"),
            &[],
        );
        assert_eq!(rc_mb1, 0);
        let multi_blob_first = String::from_utf8_lossy(&out_mb1).trim().to_string();
        let (rc_mb2, out_mb2, _) = rio::run_git_raw(
            &wt_s,
            &["hash-object", "-w", "--stdin"],
            5.0,
            Some(b"multi-block-last-blob\n"),
            &[],
        );
        assert_eq!(rc_mb2, 0);
        let multi_blob_mid = String::from_utf8_lossy(&out_mb2).trim().to_string();
        let mut mb_tx = String::new();
        let mut mb_reset_tx = String::new();
        for i in 0..95usize {
            let oid = if i == 0 {
                &multi_blob_first
            } else if i == 94 {
                &multi_blob_mid
            } else {
                &c_wt1
            };
            mb_tx.push_str(&format!("create refs/worktree/mb-{:02} {}\n", i, oid));
            mb_reset_tx.push_str(&format!("update refs/worktree/mb-{:02} {}\n", i, c_wt1));
        }
        assert_eq!(
            rio::run_git_raw(
                &wt_s,
                &["update-ref", "--create-reflog", "-m", &"m".repeat(200), "--stdin"],
                10.0,
                Some(mb_tx.as_bytes()),
                &[],
            )
            .0,
            0
        );
        assert_eq!(
            rio::run_git_raw(
                &wt_s,
                &["update-ref", "--create-reflog", "-m", "final-reset", "--stdin"],
                10.0,
                Some(mb_reset_tx.as_bytes()),
                &[],
            )
            .0,
            0
        );

        let (rc_lo1, out_lo1, _) = rio::run_git_raw(
            &wt_s,
            &["hash-object", "-w", "--stdin"],
            5.0,
            Some(b"log-only-old-blob\n"),
            &[],
        );
        assert_eq!(rc_lo1, 0);
        let log_only_blob_old = String::from_utf8_lossy(&out_lo1).trim().to_string();
        let (rc_lo2, out_lo2, _) = rio::run_git_raw(
            &wt_s,
            &["hash-object", "-w", "--stdin"],
            5.0,
            Some(b"log-only-new-blob\n"),
            &[],
        );
        assert_eq!(rc_lo2, 0);
        let log_only_blob_new = String::from_utf8_lossy(&out_lo2).trim().to_string();
        assert_eq!(
            rio::run_git(
                &wt_s,
                &[
                    "reflog",
                    "write",
                    "refs/worktree/log-only-entry",
                    &log_only_blob_old,
                    &log_only_blob_new,
                    "log-only reflog entry",
                ],
                5.0,
            )
            .0,
            0
        );

        assert_eq!(rio::run_git(&wt_s, &["fetch", &remote_s, "HEAD"], 10.0).0, 0);

        fs::write(wt.join("other.txt"), "rt-autostash-edit\n").unwrap();
        let (rc_merge, _, _) = rio::run_git(&wt_s, &["merge", "--autostash", "main"], 10.0);
        assert_ne!(rc_merge, 0, "expected conflicted merge --autostash in reftable repo");

        let adm = unlocked_linked_worktree_admin_dir(&wt).unwrap();
        assert!(adm.join("reftable").is_dir(), "expected reftable dir in adm");
        assert_eq!(uses_non_files_ref_storage(&adm, &repo.join(".git")), Ok(true));
        assert!(
            !adm.join("MERGE_AUTOSTASH").exists(),
            "MERGE_AUTOSTASH must live in reftable, not flat file"
        );
        assert!(adm.join("FETCH_HEAD").is_file(), "expected FETCH_HEAD file in adm");
        let find_second_g_block_offset = |raw: &[u8]| -> Option<(usize, u64)> {
            if raw.len() < 29 || &raw[0..4] != b"REFT" {
                return None;
            }
            let (hdr_len, ftr_len) = match raw[4] {
                1 => (24usize, 68usize),
                2 => (28usize, 72usize),
                _ => return None,
            };
            if raw.len() <= hdr_len + ftr_len {
                return None;
            }
            let body_end = raw.len() - ftr_len;
            let footer = &raw[body_end..];
            let log_pos = read_be64(&footer[hdr_len + 24..hdr_len + 32]).ok()?;
            let log_index_pos = read_be64(&footer[hdr_len + 32..hdr_len + 40]).ok()?;
            let first_off = if raw[hdr_len] == b'g' {
                0usize
            } else if log_pos > 0 {
                usize::try_from(log_pos).ok()?
            } else {
                return None;
            };
            let hdr_off = if first_off == 0 { hdr_len } else { 0 };
            let hdr_skip = hdr_off + 4;
            if first_off + hdr_skip > body_end || raw[first_off + hdr_off] != b'g' {
                return None;
            }
            let uncomp_sz = ((raw[first_off + hdr_off + 1] as usize) << 16)
                | ((raw[first_off + hdr_off + 2] as usize) << 8)
                | (raw[first_off + hdr_off + 3] as usize);
            let dst_len = uncomp_sz.checked_sub(hdr_skip)?;
            let (_, in_off) =
                inflate_reftable_log_block(&raw[first_off + hdr_skip..body_end], dst_len).ok()?;
            let off2 = first_off + hdr_skip + in_off;
            if off2 < body_end && raw[off2] == b'g' {
                Some((off2, log_index_pos))
            } else {
                None
            }
        };
        let has_indexed_g_table = fs::read_dir(adm.join("reftable"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ref"))
            .any(|e| {
                fs::read(e.path())
                    .ok()
                    .and_then(|raw| find_second_g_block_offset(&raw))
                    .is_some_and(|(_, li)| li > 0)
            });
        assert!(
            has_indexed_g_table,
            "expected multi-block `'g'` table with non-zero log_index_pos in {:?}",
            adm.join("reftable")
        );
        let (rc_as_oid, out_as_oid, _) = rio::run_git(&wt_s, &["rev-parse", "MERGE_AUTOSTASH"], 5.0);
        assert_eq!(rc_as_oid, 0);
        let autostash_oid = out_as_oid.trim().to_string();
        assert!(crate::cwg_common::is_git_oid(&autostash_oid), "{}", autostash_oid);

        fs::remove_dir_all(&wt).unwrap();
        assert!(!wt.exists());

        let rm = safe_remove_worktree(&wt_s, &repo_s, true);
        assert_eq!(rm["ok"], json!(true), "{}", rm);
        assert_eq!(rm["admin_dir_cleaned"], json!(true), "{}", rm);
        assert!(!adm.exists(), "{}", rm);
        let pfx = rm["orphan_worktree_snapshot"]["ref_prefix"]
            .as_str()
            .expect("orphan_worktree_snapshot ref_prefix")
            .to_string();

        let (_, pfx_oids, _) = rio::run_git(
            &repo_s,
            &["for-each-ref", "--format=%(objectname)", &format!("{}/", pfx)],
            5.0,
        );
        assert!(
            pfx_oids.lines().any(|o| o.trim() == c_shared_reflog),
            "snapshot must preserve overlapping reflog commit {}: {}",
            c_shared_reflog,
            pfx_oids
        );
        assert!(
            !pfx_oids.lines().any(|o| o.trim() == c_other || o.trim() == c_main_reflog),
            "snapshot must not capture sibling worktree or main-only reflog OIDs: {}",
            pfx_oids
        );

        assert_eq!(
            rio::run_git(
                &repo_s,
                &["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"],
                10.0,
            )
            .0,
            0
        );
        assert_eq!(rio::run_git(&repo_s, &["gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["fsck", "--full"], 10.0).0, 0);

        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/HEAD", pfx)], 5.0)
                .1
                .trim(),
            c_wt1
        );
        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/pseudo/MERGE_AUTOSTASH", pfx)], 5.0)
                .1
                .trim(),
            autostash_oid
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}/pseudo/MERGE_AUTOSTASH:other.txt", pfx)], 5.0).1,
            "rt-autostash-edit\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/pseudo/FETCH_HEAD", pfx)], 5.0)
                .1
                .trim(),
            c_fetch
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}/pseudo/FETCH_HEAD:fetched.txt", pfx)], 5.0).1,
            "fetched-only\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}/conflicts:stage2/conflict.txt", pfx)], 5.0).1,
            "wt-side\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["rev-parse", &format!("{}/wtref/refs/worktree/rt-pin", pfx)], 5.0)
                .1
                .trim(),
            c_wt1
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-e", &format!("{}^{{commit}}", c_reflog)], 5.0).0,
            0,
            "reftable reflog commit {} must survive git gc --prune=now",
            c_reflog
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:notes.txt", c_reflog)], 5.0).1,
            "v2-amended\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-t", &tree_old], 5.0).1.trim(),
            "tree"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:tree_old.txt", tree_old)], 5.0).1,
            "tree-old-only\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-t", &blob_old], 5.0).1.trim(),
            "blob"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-p", &blob_old], 5.0).1,
            "blob-old-only\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-p", &multi_blob_first], 5.0).1,
            "multi-block-first-blob\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-p", &multi_blob_mid], 5.0).1,
            "multi-block-last-blob\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-p", &log_only_blob_old], 5.0).1,
            "log-only-old-blob\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-p", &log_only_blob_new], 5.0).1,
            "log-only-new-blob\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-e", &format!("{}^{{commit}}", c_old_only)], 5.0).0,
            0,
            "reftable old_oid-only reflog commit {} must survive git gc --prune=now",
            c_old_only
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:old_only.txt", c_old_only)], 5.0).1,
            "only-in-old-oid\n"
        );
        assert_eq!(
            rio::run_git(&repo_s, &["cat-file", "-e", &format!("{}^{{commit}}", c_shared_reflog)], 5.0).0,
            0,
            "overlapping reftable reflog commit {} must survive main reflog expiry + git gc",
            c_shared_reflog
        );
        assert_eq!(
            rio::run_git(&repo_s, &["show", &format!("{}:shared_reflog.txt", c_shared_reflog)], 5.0).1,
            "shared-main-and-wt\n"
        );

        // 2. `files`-backend preserves both `old_oid`-only reflog commit and live `FETCH_HEAD` via flat-file path.
        let repo_f = base.join("repo-files-fetch");
        fs::create_dir_all(&repo_f).unwrap();
        let repo_f_s = repo_f.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&repo_f_s, &["init", "-b", "main"], 5.0).0, 0);
        let _ = rio::run_git(&repo_f_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo_f_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo_f.join("a.txt"), "base\n").unwrap();
        assert_eq!(rio::run_git(&repo_f_s, &["add", "a.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_f_s, &["commit", "-m", "base"], 5.0).0, 0);
        let base_f = rio::git_head_oid(&repo_f_s);

        let wt_f = base.join("wt-files-fetch");
        let wt_f_s = wt_f.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_f_s, &["worktree", "add", "--detach", &wt_f_s, &base_f], 10.0).0,
            0
        );
        let c_files_old_only = make_old_oid_reflog_commit(
            &wt_f,
            &wt_f_s,
            "files_old.txt",
            "files-old-only\n",
            "files old_oid only",
            &base_f,
        );

        assert_eq!(rio::run_git(&wt_f_s, &["fetch", &remote_s, "HEAD"], 10.0).0, 0);
        let adm_f = unlocked_linked_worktree_admin_dir(&wt_f).unwrap();
        assert_eq!(uses_non_files_ref_storage(&adm_f, &repo_f.join(".git")), Ok(false));
        let fh_path = adm_f.join("FETCH_HEAD");
        let fh_orig = fs::read_to_string(&fh_path).unwrap();
        let fh_multi = format!(
            "{}1111111111111111111111111111111111111111\tnot-for-merge\tstale/missing\n",
            fh_orig
        );
        fs::write(&fh_path, fh_multi).unwrap();

        fs::remove_dir_all(&wt_f).unwrap();
        let rm_f = safe_remove_worktree(&wt_f_s, &repo_f_s, true);
        assert_eq!(rm_f["ok"], json!(true), "{}", rm_f);
        let pfx_f = rm_f["orphan_worktree_snapshot"]["ref_prefix"]
            .as_str()
            .expect("files FETCH_HEAD orphan ref_prefix")
            .to_string();

        assert_eq!(rio::run_git(&repo_f_s, &["gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git(&repo_f_s, &["fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git(&repo_f_s, &["rev-parse", &format!("{}/pseudo/FETCH_HEAD", pfx_f)], 5.0)
                .1
                .trim(),
            c_fetch
        );
        assert_eq!(
            rio::run_git(&repo_f_s, &["show", &format!("{}/pseudo/FETCH_HEAD:fetched.txt", pfx_f)], 5.0).1,
            "fetched-only\n"
        );
        assert_eq!(
            rio::run_git(&repo_f_s, &["cat-file", "-e", &format!("{}^{{commit}}", c_files_old_only)], 5.0).0,
            0,
            "files old_oid-only reflog commit {} must survive git gc --prune=now",
            c_files_old_only
        );
        assert_eq!(
            rio::run_git(&repo_f_s, &["show", &format!("{}:files_old.txt", c_files_old_only)], 5.0).1,
            "files-old-only\n"
        );

        // 3. Corrupted `reftable` table files in orphan admin_dir fail closed without deleting `admin_dir`.
        let wt_bad = base.join("wt-reftable-corrupt");
        let wt_bad_s = wt_bad.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_bad_s, &base_oid], 10.0).0,
            0
        );
        let adm_bad = unlocked_linked_worktree_admin_dir(&wt_bad).unwrap();
        fs::remove_dir_all(&wt_bad).unwrap();
        for ent in fs::read_dir(adm_bad.join("reftable")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("ref") {
                fs::write(&p, [0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
            }
        }
        let rm_bad = safe_remove_worktree(&wt_bad_s, &repo_s, true);
        assert_eq!(rm_bad["ok"], json!(false), "{}", rm_bad);
        assert!(adm_bad.exists(), "corrupt reftable admin_dir must stay intact");

        // 3a1. Corrupt footer CRC32 in a `.ref` file fails closed.
        let wt_crc = base.join("wt-reftable-bad-crc");
        let wt_crc_s = wt_crc.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_crc_s, &base_oid], 10.0).0,
            0
        );
        let adm_crc = unlocked_linked_worktree_admin_dir(&wt_crc).unwrap();
        fs::remove_dir_all(&wt_crc).unwrap();
        for ent in fs::read_dir(adm_crc.join("reftable")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("ref") {
                let mut raw = fs::read(&p).unwrap();
                let last = raw.len() - 1;
                raw[last] ^= 0x01;
                fs::write(&p, raw).unwrap();
                break;
            }
        }
        let rm_crc = safe_remove_worktree(&wt_crc_s, &repo_s, true);
        assert_eq!(rm_crc["ok"], json!(false), "{}", rm_crc);
        assert!(adm_crc.exists(), "bad-CRC reftable admin_dir must stay intact");

        // 3a2. Missing `tables.list` fails closed.
        let wt_nolist = base.join("wt-reftable-no-tables-list");
        let wt_nolist_s = wt_nolist.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_nolist_s, &base_oid], 10.0).0,
            0
        );
        let adm_nolist = unlocked_linked_worktree_admin_dir(&wt_nolist).unwrap();
        fs::remove_dir_all(&wt_nolist).unwrap();
        fs::remove_file(adm_nolist.join("reftable").join("tables.list")).unwrap();
        let rm_nolist = safe_remove_worktree(&wt_nolist_s, &repo_s, true);
        assert_eq!(rm_nolist["ok"], json!(false), "{}", rm_nolist);
        assert!(adm_nolist.exists(), "missing tables.list admin_dir must stay intact");

        // 3a3. Corrupted 2nd `'g'` block type byte with untouched footer CRC32 fails closed (both unindexed and indexed `'g'` tables).
        let setup_second_g_corrupt_case = |label: &str, ref_prefix: &str, count: usize| {
            let wt_c = base.join(label);
            let wt_c_s = wt_c.to_string_lossy().into_owned();
            assert_eq!(
                rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_c_s, &base_oid], 10.0).0,
                0
            );
            let mut tx = String::new();
            for i in 0..count {
                tx.push_str(&format!("create {}{:03} {}\n", ref_prefix, i, base_oid));
            }
            assert_eq!(
                rio::run_git_raw(
                    &wt_c_s,
                    &["update-ref", "--create-reflog", "-m", &"c".repeat(200), "--stdin"],
                    10.0,
                    Some(tx.as_bytes()),
                    &[],
                )
                .0,
                0
            );
            let adm_c = unlocked_linked_worktree_admin_dir(&wt_c).unwrap();
            fs::remove_dir_all(&wt_c).unwrap();
            let mut target: Option<(PathBuf, usize, u64)> = None;
            for ent in fs::read_dir(adm_c.join("reftable")).unwrap() {
                let p = ent.unwrap().path();
                if p.extension().and_then(|s| s.to_str()) == Some("ref") {
                    let raw = fs::read(&p).unwrap();
                    if let Some((off2, li)) = find_second_g_block_offset(&raw) {
                        target = Some((p, off2, li));
                        break;
                    }
                }
            }
            let (tbl_path, off2, li) = target.expect("expected multi-block `'g'` table");
            (wt_c_s, adm_c, tbl_path, off2, li)
        };

        // Case A: 2 `'g'` blocks without `'i'` index (`log_index_pos == 0`): flip 2nd `'g'` -> `'o'`.
        let (wt_nb_s, adm_nb, tbl_nb, off2_nb, li_nb) =
            setup_second_g_corrupt_case("wt-reftable-2g-unindexed", "refs/worktree/nb-", 28);
        assert_eq!(li_nb, 0, "expected unindexed multi-block table for 28 refs");
        let mut raw_nb = fs::read(&tbl_nb).unwrap();
        assert_eq!(raw_nb[off2_nb], b'g');
        raw_nb[off2_nb] = b'o';
        fs::write(&tbl_nb, &raw_nb).unwrap();
        let rm_nb = safe_remove_worktree(&wt_nb_s, &repo_s, true);
        assert_eq!(rm_nb["ok"], json!(false), "{}", rm_nb);
        assert!(adm_nb.exists(), "2nd-block `'o'`-corrupted unindexed reftable admin_dir must stay intact");

        // Case B: >=4 `'g'` blocks with `'i'` index (`log_index_pos > 0`): flip 2nd `'g'` -> `'o'`, then `'g'` -> `'i'`.
        let (wt_ib_s, adm_ib, tbl_ib, off2_ib, li_ib) =
            setup_second_g_corrupt_case("wt-reftable-ng-indexed", "refs/worktree/ib-", 95);
        assert!(li_ib > 0, "expected indexed multi-block table for 95 refs");
        let mut raw_ib = fs::read(&tbl_ib).unwrap();
        assert_eq!(raw_ib[off2_ib], b'g');
        for fake_typ in [b'o', b'i'] {
            raw_ib[off2_ib] = fake_typ;
            fs::write(&tbl_ib, &raw_ib).unwrap();
            let rm_ib = safe_remove_worktree(&wt_ib_s, &repo_s, true);
            assert_eq!(rm_ib["ok"], json!(false), "{}", rm_ib);
            assert!(
                adm_ib.exists(),
                "2nd-block `'{}'`-corrupted indexed reftable admin_dir must stay intact",
                fake_typ as char
            );
        }

        // 3a4. Log-only table (`git reflog write`) with 1st block type corrupted (`'g'` -> `'o'/'i'/'r'`) and untouched footer CRC32 fails closed.
        let wt_lo = base.join("wt-reftable-log-only-corrupt");
        let wt_lo_s = wt_lo.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo_s, &["worktree", "add", "--detach", &wt_lo_s, &base_oid], 10.0).0,
            0
        );
        let lo_pad_tx: String = (0..16)
            .map(|i| format!("create refs/worktree/lo-pad-{:02} {}\n", i, base_oid))
            .collect();
        assert_eq!(
            rio::run_git_raw(
                &wt_lo_s,
                &["update-ref", "--no-create-reflog", "--stdin"],
                5.0,
                Some(lo_pad_tx.as_bytes()),
                &[],
            )
            .0,
            0
        );
        assert_eq!(
            rio::run_git(
                &wt_lo_s,
                &[
                    "reflog",
                    "write",
                    "refs/worktree/log-only-corrupt",
                    &base_oid,
                    &base_oid,
                    "log-only corrupt",
                ],
                5.0,
            )
            .0,
            0
        );
        let adm_lo = unlocked_linked_worktree_admin_dir(&wt_lo).unwrap();
        fs::remove_dir_all(&wt_lo).unwrap();
        let mut log_only_tbl: Option<(PathBuf, usize)> = None;
        for ent in fs::read_dir(adm_lo.join("reftable")).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("ref") {
                let raw = fs::read(&p).unwrap();
                let (hdr_len, ftr_len) = if raw.get(4) == Some(&2) { (28, 72) } else { (24, 68) };
                if raw.len() > hdr_len + ftr_len && raw[hdr_len] == b'g' {
                    let footer = &raw[raw.len() - ftr_len..];
                    let log_pos = read_be64(&footer[hdr_len + 24..hdr_len + 32]).unwrap();
                    let log_index_pos = read_be64(&footer[hdr_len + 32..hdr_len + 40]).unwrap();
                    if log_pos == 0 && log_index_pos == 0 {
                        log_only_tbl = Some((p, hdr_len));
                        break;
                    }
                }
            }
        }
        let (lo_path, lo_hdr_len) =
            log_only_tbl.expect("expected log-only `.ref` table from `git reflog write`");
        let mut raw_lo = fs::read(&lo_path).unwrap();
        for fake_typ in [b'o', b'i', b'r'] {
            raw_lo[lo_hdr_len] = fake_typ;
            fs::write(&lo_path, &raw_lo).unwrap();
            let rm_lo = safe_remove_worktree(&wt_lo_s, &repo_s, true);
            assert_eq!(rm_lo["ok"], json!(false), "{}", rm_lo);
            assert!(
                adm_lo.exists(),
                "1st-block `'{}'`-corrupted log-only reftable admin_dir must stay intact",
                fake_typ as char
            );
        }

        // 3b. SHA-256 `reftable` repo preserves `old_oid`-only linked worktree reflog across reflog expiry + gc.
        let repo256 = base.join("repo-reftable-sha256");
        fs::create_dir_all(&repo256).unwrap();
        let repo256_s = repo256.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(
                &repo256_s,
                &["init", "--object-format=sha256", "--ref-format=reftable", "-b", "main"],
                5.0,
            )
            .0,
            0
        );
        let _ = rio::run_git(&repo256_s, &["config", "user.email", "t@example.com"], 5.0);
        let _ = rio::run_git(&repo256_s, &["config", "user.name", "Test"], 5.0);
        fs::write(repo256.join("base256.txt"), "base256\n").unwrap();
        assert_eq!(rio::run_git(&repo256_s, &["add", "base256.txt"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo256_s, &["commit", "-m", "base256"], 5.0).0, 0);
        let base256 = rio::git_head_oid(&repo256_s);

        let wt256 = base.join("wt-reftable-sha256");
        let wt256_s = wt256.to_string_lossy().into_owned();
        assert_eq!(
            rio::run_git(&repo256_s, &["worktree", "add", "--detach", &wt256_s, &base256], 10.0).0,
            0
        );
        let c256_old = make_old_oid_reflog_commit(
            &wt256,
            &wt256_s,
            "s256.txt",
            "sha256-old-only\n",
            "sha256 old_oid only",
            &base256,
        );
        assert_eq!(c256_old.len(), 64, "expected 64-hex SHA-256 OID: {}", c256_old);

        fs::remove_dir_all(&wt256).unwrap();
        let rm256 = safe_remove_worktree(&wt256_s, &repo256_s, true);
        assert_eq!(rm256["ok"], json!(true), "{}", rm256);
        assert_eq!(rm256["admin_dir_cleaned"], json!(true), "{}", rm256);
        assert_eq!(
            rio::run_git(
                &repo256_s,
                &["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"],
                10.0,
            )
            .0,
            0
        );
        assert_eq!(rio::run_git(&repo256_s, &["gc", "--prune=now"], 15.0).0, 0);
        assert_eq!(rio::run_git(&repo256_s, &["fsck", "--full"], 10.0).0, 0);
        assert_eq!(
            rio::run_git(&repo256_s, &["cat-file", "-e", &format!("{}^{{commit}}", c256_old)], 5.0).0,
            0
        );
        assert_eq!(
            rio::run_git(&repo256_s, &["show", &format!("{}:s256.txt", c256_old)], 5.0).1,
            "sha256-old-only\n"
        );
    }
}
