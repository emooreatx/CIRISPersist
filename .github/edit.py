# the room of the scene, with the person's own name too
p="tests/persons_in_rooms.rs"; s=open(p).read()
a="async fn a_room_that_names_d1(dsn: &str) -> World {\n    let mut w = world(dsn).await;\n    let founders = [&w.ra, &w.p.b, &w.rc]"
assert s.count(a)==1
s=s.replace(a,"async fn a_room_that_names_d1(dsn: &str) -> World {\n    a_room_that_names(dsn, true).await\n}\n\nasync fn a_room_that_names(dsn: &str, d1: bool) -> World {\n    let mut w = world(dsn).await;\n    let of_p = if d1 { &w.p.b } else { &w.p.a };\n    let founders = [&w.ra, of_p, &w.rc]")
b="for q in [&w.p.b, &w.rc] {"
assert s.count(b)==1
s=s.replace(b,"for q in [of_p, &w.rc] {")
s+=open(".github/grants_scene.rs").read()
open(p,"w").write(s)
