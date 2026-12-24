# Temporary (second try): each part of the repair taken out alone must turn a test red.
import re, subprocess, sys
p = 'crates/warden-analyzer/src/rules.rs'
whole = open(p, encoding='utf8').read()
parts = [
    ('nothing taken out', '', ''),
    ('pip: its folder counts', ' || names.iter().rev().skip(1).any(|name| name == "site-packages")', ''),
    ('pip: any folder with such a name', 'any(|name| name == "site-packages")', 'any(|name| name.contains("site-packages"))'),
    ('pip: a folder outside of the project', '            return (false, vec![]);\n', '            return (false, p.split(\'\\\\\').map(String::from).collect());\n'),
    ('git: a pack that is being written counts', 'names.object_draft.is_match(p) || names.pack_draft.is_match(p) || ', 'names.object_draft.is_match(p) || '),
    ('git: a pack in one entry or two gets no name', 'same_folder(&names.pack, &c["objects"]) || same_folder(&names.pack_draft, &c["objects"])', 'same_folder(&names.pack_draft, &c["objects"])'),
    ('git: the pack may be in any folder', 're.captures(to).is_some_and(|c| &c["objects"] == objects)', '{ let _ = objects; re.is_match(to) }'),
    ('git: a pack may become anything', '|c| same_folder(&names.pack, &c["objects"]) ||', '|c| !to.is_empty() ||'),
    ('git: its lists are moved files', 'list.or_else(|| p.strip_suffix', 'list.filter(|_| false).or_else(|| p.strip_suffix'),
    ('new pack: its objects count', 'filter(|_| t - self.t <= 10_000)', 'filter(|_| t < self.t)'),
    ('new pack: for ever', 'filter(|_| t - self.t <= 10_000)', 'filter(|_| t >= self.t)'),
    ('new pack: in any repository', 'let Some(rest) = p.strip_prefix(self.objects.as_str()).filter', 'let Some(rest) = p.split_once(r"\\objects\\").map(|x| x.1).filter'),
    ('new pack: other packs and lists too', 'folder.len() == 2 && matches!', 'matches!'),
    ('new pack: any file in these folders', ' && matches!(name.len(), 0 | 38 | 62) && hex(folder) && hex(name)', ' && hex(folder) && (hex(name) || !name.is_empty())'),
    ('new pack: the folders of the objects count', 'matches!(name.len(), 0 | 38 | 62)', 'matches!(name.len(), 38 | 62)'),
    ('new pack: deleted as well, and nothing is told', '                        st.deletes.extend(pack.gone);\n', '                        drop(pack.gone);\n'),
    ('new pack: a file that is called like one is enough', '|(at, from)| t - at <= 1_000 && gets_its_name(from, &p)) => {', '|(at, from)| t - at <= 1_000 && gets_its_name(from, &p)) || working_names().pack.is_match(&p) => {'),
    ('new pack: only its first file gets a name', '                        st.new_pack = Some(NewPack { t,', '                        st.scratch_moved = None;\n                        st.new_pack = Some(NewPack { t,'),
    ('new pack: what Windows records before stays', '                        st.modifies.remove(st.modifies.len() - 1 - back);\n', '                        let _ = back;\n'),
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
