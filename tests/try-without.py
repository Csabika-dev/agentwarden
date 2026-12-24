# Temporary: each part of the repair taken out alone must turn a test red.
import re, subprocess, sys
p = 'crates/warden-analyzer/src/rules.rs'
whole = open(p, encoding='utf8').read()
parts = [
    ('nothing taken out', '', ''),
    ('many programs: high again', '"process_storm",\n                    Severity::Medium,', '"process_storm",\n                    Severity::High,'),
    ('many programs: told again and again', '                st.many_told = true;\n', ''),
    ('many programs: once for ever, not once a run', '            st.many_told = false;\n', ''),
    ('nothing is made again', '        own || names.iter().any(|name| warden_core::deletes::rebuilt_folder(name, true))\n', '        let _ = (own, names);\n        false\n'),
    ('only the own tmp and home', '        own || names.iter().any(|name| warden_core::deletes::rebuilt_folder(name, true))\n', '        let _ = names;\n        own\n'),
    ('the own home counts', 'Some("tmp" | "home")), names)', 'Some("tmp")), names)'),
    ('the folders above the project count', "= p[root.len()..].split('\\\\').skip(1)", "= p.split('\\\\').skip(1)"),
    ('the outer folder instead of the project', '.max_by_key(|r| r.len())', '.min_by_key(|r| r.len())'),
    ('packages: their files are told', '.filter(|_| !st.scope.as_ref().is_some_and(|s| s.in_packages(&norm_path(path))))', ''),
    ('packages: also in the own tmp and home', '        !own && names.iter()', '        let _ = own;\n        names.iter()'),
    ('packages: dist and tmp too', '"node_modules" | ".venv" | "venv" | "site-packages" | "target"', '"node_modules" | ".venv" | "venv" | "site-packages" | "target" | "dist" | "tmp"'),
    ('packages: moved out of one is not told', 'told(resource).into_iter().chain(told(renamed_to)).max()', 'told(resource)'),
    ('packages: moved into one is not told', 'told(resource).into_iter().chain(told(renamed_to)).max()', 'if renamed_to.is_empty() { told(resource) } else { told(renamed_to) }'),
    ('deleting there counts', '                "file.delete" if from_scratch => {}\n', ''),
    ('changing there counts', '                "file.modify" if stays_scratch => {}\n', ''),
    ('moving there counts', '                "file.rename" if stays_scratch => st.scratch_moved = Some((t, p.clone())),\n', ''),
    ('moved out, in two entries, does not count', 'if from_scratch || moved_out {', 'if from_scratch {'),
    ('moved out, in one entry, does not count', 'if from_scratch || moved_out {', 'if moved_out {'),
    ('tools: what they write counts', 'let from_scratch = being_written(&p) || scratch(&p);', 'let from_scratch = scratch(&p);'),
    ('tools: a move in one entry counts', ' || gets_its_name(&p, to)', ''),
    ('tools: a move in two entries counts', '                "file.rename" if st.scratch_moved.as_ref().is_some_and(|(at, from)| t - at <= 1_000 && gets_its_name(from, &p)) => st.scratch_moved = None,\n', ''),
    ('git: a file that is written again stays deleted', 'if matches!(a, "file.create" | "file.modify") {', 'if false {'),
    ('git: only the newest deleted file is looked at', '.position(|d| d.2 == p)', '.position(|_| true)'),
    ('git: what a Mac tells last does not count', 'if matches!(a, "file.create" | "file.modify") {', 'if a == "file.create" {'),
    ('git: its locks are moved files', ' || git_lock(p).is_some()', ''),
    ('git: locks outside of .git too', 'to.contains(r"\\.git\\") && !to', '!to'),
    ('git: locks of the history too', ' && !to.contains(r"\\objects\\")', ''),
    ('git: a lock may become anything', 'git_lock(p) == Some(to)', 'git_lock(p).is_some()'),
    ('git: any file may take the place of an object', 'git.is_match(p) && object.is_match(to)', 'object.is_match(to)'),
    ('git: a finished object is like a new one', '    let [git, _, clang] = working_names();\n    git.is_match(p)', '    let [git, object, clang] = working_names();\n    object.is_match(p) || git.is_match(p)'),
    ('git: its file may become anything', 'git.is_match(p) && object.is_match(to)', 'git.is_match(p)'),
    ('clang: its file may become anything', 'clang.captures(p).is_some_and(|c| to.strip_suffix(".o") == Some(&c[1]))', 'clang.is_match(p)'),
    ('clang: its file may become any object file', 'clang.captures(p).is_some_and(|c| to.strip_suffix(".o") == Some(&c[1]))', 'clang.is_match(p) && to.ends_with(".o")'),
    ('the login question is told', '                found.retain(|f| f.rule != "sensitive_file_in_command");\n', ''),
    ('every login of that kind is quiet', 'is_none_or(|s| s.login.as_deref() == Some(id))', 'is_none_or(|_| !id.is_empty())'),
    ('the login question with more behind it is quiet', "[\"']{0,2}$\"#", "[\"']{0,2}\"#"),
]
bad = 0
for name, a, b in parts:
    if a and whole.count(a) != 1:
        print(f'PLACE NOT THERE ({whole.count(a)}): {name}', flush=True); bad += 1; continue
    open(p, 'w', encoding='utf8').write(whole.replace(a, b) if a else whole)
    r = subprocess.run(['cargo', 'test', '--locked', '-q', '-p', 'warden-analyzer'], capture_output=True, text=True)
    out = r.stdout + r.stderr
    red = sorted(set(re.findall(r'^    (rules::tests::\w+|\w+::\w+::\w+)$', out, re.M)))
    ok = (r.returncode == 0) == (not a) and 'could not compile' not in out
    bad += not ok
    print(f"{'as expected' if ok else 'NOT AS EXPECTED'}: {name}: {'green' if r.returncode == 0 else 'red: ' + ', '.join(x.split('::')[-1] for x in red)}{' DOES NOT COMPILE' if 'could not compile' in out else ''}", flush=True)
    if 'could not compile' in out: print(out[-1500:], flush=True)
open(p, 'w', encoding='utf8').write(whole)
sys.exit(bad != 0)
