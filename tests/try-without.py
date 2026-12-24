# Temporary: each part of the repair taken out alone must turn a test red.
import re, subprocess, sys
p = 'crates/warden-analyzer/src/rules.rs'
whole = open(p, encoding='utf8').read()
parts = [
    ('nothing taken out', '', ''),
    ('many programs: high again', '"process_storm",\n                    Severity::Medium,', '"process_storm",\n                    Severity::High,'),
    ('many programs: told again and again', '                st.many_told = true;\n', ''),
    ('many programs: once for ever, not once a run', '            st.many_told = false;\n', ''),
    ('nothing is made again', '        own || names().any(|name| warden_core::deletes::rebuilt_folder(name, true))\n', '        let _ = own;\n        false\n'),
    ('only the own tmp and home', '        own || names().any(|name| warden_core::deletes::rebuilt_folder(name, true))\n', '        own\n'),
    ('the own home counts', 'Some("tmp" | "home")', 'Some("tmp")'),
    ('the folders above the project count', "|| p[root.len()..].split('\\\\').skip(1);", "|| p.split('\\\\').skip(1);"),
    ('the outer folder instead of the project', '.max_by_key(|r| r.len())', '.min_by_key(|r| r.len())'),
    ('folders that were not given', '        let Some(root) = self.grants.iter().chain([&self.workspace]).filter(|r| under(&p, r)).max_by_key(|r| r.len()) else {\n            return false;\n        };\n', '        let none = String::new();\n        let root = self.grants.iter().chain([&self.workspace]).filter(|r| under(&p, r)).max_by_key(|r| r.len()).unwrap_or(&none);\n'),
    ('deleting there counts', '                "file.delete" if from_scratch => {}\n', ''),
    ('changing there counts', '                "file.modify" if stays_scratch => {}\n', ''),
    ('moving there counts', '                "file.rename" if stays_scratch => st.scratch_moved = Some((t, git)),\n', ''),
    ('moved out, in two entries, does not count', 'if from_scratch || moved_out {', 'if from_scratch {'),
    ('moved out, in one entry, does not count', 'if from_scratch || moved_out {', 'if moved_out {'),
    ('git: what it writes counts', 'let from_scratch = git || scratch(&p);', 'let from_scratch = scratch(&p);'),
    ('git: its move in one entry counts', ' || git && git_object(to)', ''),
    ('git: its move in two entries counts', '                "file.rename" if git_object(&p) && st.scratch_moved.is_some_and(|(at, git)| git && t - at <= 1_000) => st.scratch_moved = None,\n', ''),
    ('git: any file may take the place of an object', '|(at, git)| git && t - at', '|(at, _)| t - at'),
    ('git: a finished object is like a new one', 'let git = git_temp(&p);', 'let git = git_temp(&p) || git_object(&p);'),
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
