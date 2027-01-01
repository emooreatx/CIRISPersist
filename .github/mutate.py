"""One mistake in the code. `mutate.py <n>`"""
import re, sys
def sub(p, a, b, n=1):
    t = open(p).read(); assert t.count(a) == n, (p, a, t.count(a)); open(p, "w").write(t.replace(a, b))
F = "src/ffi/pyo3.rs"; m = sys.argv[1]
if m == "none": pass
elif m == "no-progress": sub(F, "return crate::store::moving::under_way().map(how_far);", "return crate::store::moving::under_way().map(how_far).and(None);")
elif m == "slot-keeps-gil": sub(F, "if Python::try_attach(|py| py.detach(wait)).is_none() {", "if Python::try_attach(|_| wait()).is_none() {")
elif m == "move-refusal-ignored": sub("src/store/moving/at_open.rs", "let (came, kept) = move_it(&old, &how, &mut tell)?;", "let Ok((came, kept)) = move_it(&old, &how, &mut tell) else { return Ok(nothing) };")
elif m == "not-yet-is-transient": sub("src/store/ceg/mod.rs", 'Err(E::never(format!("ceg: not yet: {function}")))', 'Err(E::backend(format!("ceg: not yet: {function}")))')
elif m == "start-keeps-gil": sub(F, "py.detach(|| runtime.block_on(engine.start()))", "runtime.block_on(engine.start())")
else: raise SystemExit(m)
