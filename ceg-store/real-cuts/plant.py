import sys
m = sys.argv[1]
f, s = 'src/files/f2fs.rs', 'src/files/system.rs'
after = '        file.checkpoint()?;\n        self.0.store'
store = '        self.0.store'
plants = {
    'none': None,
    'no-after': (f, after, store),
    'no-before': (f, '            file.settle()?;', '            let _ = file;'),
    'no-touch': (f, '        file.touch()?;\n', ''),
    'after-first': (f, '        file.touch()?;\n        file.fsync()?;\n        file.checkpoint()?;', '        file.touch()?;\n        file.checkpoint()?;\n        file.fsync()?;'),
    'touch-last': (f, '        file.touch()?;\n        file.fsync()?;\n', '        file.fsync()?;\n        file.touch()?;\n'),
    'fits-4096': (f, 'FITS: u64 = 2048', 'FITS: u64 = 4096'),
    'fits-3800': (f, 'FITS: u64 = 2048', 'FITS: u64 = 3800'),
    'block-0': (f, 'size >= BLOCK', 'size >= 1000'),
    'kept-on-error': (f, '!self.0.swap(false, SeqCst)', '!self.0.load(SeqCst)'),
    'always-made': (f, 'AtomicBool::new(made)', 'AtomicBool::new(made || true)'),
    'never-f2fs': (s, 'if volume.f2fs {', 'if volume.f2fs && false {'),
    'no-fsync': (f, '        file.fsync()?;\n', ''),
}
p = plants[m]
if p:
    t = open(p[0]).read()
    assert t.count(p[1]) == 1, (m, t.count(p[1]))
    open(p[0], 'w').write(t.replace(p[1], p[2]))
