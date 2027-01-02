"""Tests of cut_feature.py. Run: python3 -m unittest discover -s scripts/cut"""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cut_feature as cf  # noqa: E402

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cut_feature.py")


def cut(src, false=("postgres",), true=()):
    fv = {f: False for f in false}
    fv.update({f: True for f in true})
    fc = cf.FileCut(src, fv, "t.rs")
    fc.run()
    return cf.apply_edits(src, fc.edits, "t.rs")


def d(s):
    return textwrap.dedent(s).lstrip("\n")


class Items(unittest.TestCase):
    def eq(self, src, want, **kw):
        self.assertEqual(cut(d(src), **kw), d(want))

    def test_fn_with_docs_and_attributes(self):
        self.eq('''
            use a;

            /// docs
            /// more docs
            #[inline]
            #[cfg(feature = "postgres")]
            #[allow(dead_code)]
            pub async fn f(x: u8) -> Result<(), E> {
                if x > 1 { return Err(E); }
                Ok(())
            }

            fn g() {}
            ''', '''
            use a;

            fn g() {}
            ''')

    def test_attribute_between_docs_and_tokio_test(self):
        self.eq('''
            fn a() {}
            /// the doc
            #[tokio::test]
            #[cfg(feature = "postgres")]
            /// a doc after
            async fn t() {
                assert!(true);
            }
            #[test]
            fn b() {}
            ''', '''
            fn a() {}
            #[test]
            fn b() {}
            ''')

    def test_plain_comment_between_doc_and_attribute_goes_too(self):
        self.eq('''
            fn a() {}
            /// doc
            // a remark
            #[cfg(feature = "postgres")]
            fn t() {}
            fn b() {}
            ''', '''
            fn a() {}
            fn b() {}
            ''')

    def test_blank_line_keeps_the_doc_above_out(self):
        # a doc comment separated by a blank line does not belong to the thing
        self.eq('''
            /// belongs to a
            fn a() {}

            #[cfg(feature = "postgres")]
            fn t() {}
            ''', '''
            /// belongs to a
            fn a() {}

            ''')

    def test_struct_enum_trait_impl_const_static_type_use(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            struct A { x: u8 }
            #[cfg(feature = "postgres")]
            struct B(u8);
            #[cfg(feature = "postgres")]
            struct C;
            #[cfg(feature = "postgres")]
            enum E { X, Y(u8) }
            #[cfg(feature = "postgres")]
            trait T { fn f(&self); }
            #[cfg(feature = "postgres")]
            impl<T: X> Tr for S<T> where T: Y { fn f() {} }
            #[cfg(feature = "postgres")]
            const N: [u8; 3] = [1, 2, 3];
            #[cfg(feature = "postgres")]
            static S: Foo = Foo { a: 1 };
            #[cfg(feature = "postgres")]
            type Al = std::collections::HashMap<u8, u8>;
            #[cfg(feature = "postgres")]
            use a::{b, c};
            #[cfg(feature = "postgres")]
            pub(crate) unsafe fn u() {}
            #[cfg(feature = "postgres")]
            extern crate foo;
            #[cfg(feature = "postgres")]
            pub mod inline { fn x() {} }
            #[cfg(feature = "postgres")]
            mod outline;
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_macro_call_and_macro_rules(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            thing! { a, b }
            #[cfg(feature = "postgres")]
            other!(a, b);
            #[cfg(feature = "postgres")]
            macro_rules! m { () => { 1 } }
            #[cfg(feature = "postgres")]
            macro_rules! n ( () => { 1 } );
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_const_fn_and_extern_block(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            pub const fn f() -> u8 { 1 }
            #[cfg(feature = "postgres")]
            extern "C" { fn g(); }
            #[cfg(feature = "postgres")]
            extern "C" fn h() {}
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_use_inside_a_function(self):
        self.eq('''
            fn f() {
                #[cfg(feature = "postgres")]
                use crate::pg::Thing;
                #[cfg(feature = "sqlite")]
                use crate::sq::Thing;
                Thing::go();
            }
            ''', '''
            fn f() {
                #[cfg(feature = "sqlite")]
                use crate::sq::Thing;
                Thing::go();
            }
            ''')


class Positions(unittest.TestCase):
    def eq(self, src, want, **kw):
        self.assertEqual(cut(d(src), **kw), d(want))

    def test_field_in_the_middle_and_last(self):
        self.eq('''
            struct S {
                a: u8,
                #[cfg(feature = "postgres")]
                b: HashMap<u8, Vec<u8>>,
                c: u8,
                /// doc
                #[cfg(feature = "postgres")]
                pub d: Box<dyn Fn(u8, u8) -> u8>,
            }
            ''', '''
            struct S {
                a: u8,
                c: u8,
            }
            ''')

    def test_last_field_without_trailing_comma(self):
        self.eq('''
            struct S {
                a: u8,
                #[cfg(feature = "postgres")]
                b: HashMap<u8, u8>
            }
            ''', '''
            struct S {
                a: u8,
            }
            ''')

    def test_struct_literal_field(self):
        self.eq('''
            let s = S {
                a: 1,
                #[cfg(feature = "postgres")]
                b: f(1, 2),
                c: 3,
            };
            ''', '''
            let s = S {
                a: 1,
                c: 3,
            };
            ''')

    def test_enum_variants(self):
        self.eq('''
            enum E {
                A,
                #[cfg(feature = "postgres")]
                B { x: u8, y: u8 },
                #[cfg(feature = "postgres")]
                C(u8, u8),
                #[cfg(feature = "postgres")]
                D = 4,
                F,
                #[cfg(feature = "postgres")]
                G(HashMap<u8, u8>)
            }
            ''', '''
            enum E {
                A,
                F,
            }
            ''')

    def test_match_arms_including_the_last(self):
        self.eq('''
            match x {
                A => 1,
                #[cfg(feature = "postgres")]
                B(y) if y > 1 => { let z = y; z }
                #[cfg(feature = "postgres")]
                C { a, .. } => foo(a, 2),
                D => if a { 1 } else { 2 },
                #[cfg(feature = "postgres")]
                E => if a { 1 } else if b { 2 } else { 3 }
                #[cfg(feature = "postgres")]
                _ => unreachable!()
            }
            ''', '''
            match x {
                A => 1,
                D => if a { 1 } else { 2 },
            }
            ''')

    def test_arm_with_a_block_body_and_a_comma(self):
        self.eq('''
            match x {
                #[cfg(feature = "postgres")]
                A => { a(); b() },
                #[cfg(feature = "postgres")]
                B => match y { _ => 1 },
                C => 2,
            }
            ''', '''
            match x {
                C => 2,
            }
            ''')

    def test_arm_body_with_generics_and_turbofish(self):
        self.eq('''
            match x {
                #[cfg(feature = "postgres")]
                A => f::<u8, u8>(1),
                B => 2,
            }
            ''', '''
            match x {
                B => 2,
            }
            ''')

    def test_statements(self):
        self.eq('''
            fn f() {
                let a = 1;
                #[cfg(feature = "postgres")]
                let b = g(a, 2);
                #[cfg(feature = "postgres")]
                h(b);
                #[cfg(feature = "postgres")]
                let Some(c) = k() else { return };
                a
            }
            ''', '''
            fn f() {
                let a = 1;
                a
            }
            ''')

    def test_blocks_and_if(self):
        self.eq('''
            fn f() {
                #[cfg(feature = "postgres")]
                {
                    a();
                    b();
                }
                #[cfg(feature = "postgres")]
                if x { a() } else if y { b() } else { c() }
                #[cfg(feature = "postgres")]
                for i in 0..3 { a(i); }
                #[cfg(feature = "postgres")]
                unsafe { a(); }
                keep();
            }
            ''', '''
            fn f() {
                keep();
            }
            ''')

    def test_call_arguments_and_vec(self):
        self.eq('''
            fn f() {
                call(
                    a,
                    #[cfg(feature = "postgres")]
                    b.into(),
                    c,
                );
                let v = vec![
                    1,
                    #[cfg(feature = "postgres")]
                    2,
                ];
            }
            ''', '''
            fn f() {
                call(
                    a,
                    c,
                );
                let v = vec![
                    1,
                ];
            }
            ''')

    def test_parameters(self):
        self.eq('''
            fn f(
                a: u8,
                #[cfg(feature = "postgres")] b: HashMap<u8, u8>,
                c: u8,
            ) {}
            ''', '''
            fn f(
                a: u8,
                c: u8,
            ) {}
            ''')

    def test_inline_attribute_on_one_line(self):
        self.assertEqual(cut('fn f(a: u8, #[cfg(feature = "postgres")] b: u8, c: u8) {}\n'),
                         'fn f(a: u8, c: u8) {}\n')

    def test_method_in_impl_and_trait(self):
        self.eq('''
            impl S {
                #[cfg(feature = "postgres")]
                pub fn a(&self) {}
                pub fn b(&self) {}
                #[cfg(feature = "postgres")]
                const X: u8 = 1;
                #[cfg(feature = "postgres")]
                type Y = u8;
            }
            trait T {
                #[cfg(feature = "postgres")]
                fn a(&self) -> u8;
                fn b(&self);
            }
            ''', '''
            impl S {
                pub fn b(&self) {}
            }
            trait T {
                fn b(&self);
            }
            ''')

    def test_nested_removal_is_one_edit(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            mod a {
                #[cfg(feature = "postgres")]
                fn inner() {}
                #[cfg(any(feature = "postgres", feature = "sqlite"))]
                fn other() {}
            }
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')


class Expressions(unittest.TestCase):
    def eq(self, src, want, **kw):
        self.assertEqual(cut(d(src), **kw), d(want))

    def test_true_removes_the_attribute_only(self):
        self.eq('''
            #[cfg(not(feature = "postgres"))]
            fn f() {}
            ''', '''
            fn f() {}
            ''')

    def test_true_with_the_feature_set_true(self):
        self.eq('''
            #[cfg(feature = "host")]
            fn f() {}
            #[cfg(not(feature = "host"))]
            fn g() {}
            ''', '''
            fn f() {}
            ''', false=(), true=("host",))

    def test_rewrites(self):
        self.eq('''
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            fn a() {}
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            fn b() {}
            #[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
            fn c() {}
            #[cfg(all(feature = "postgres", feature = "sqlite"))]
            fn d() {}
            #[cfg(not(any(feature = "postgres", feature = "sqlite")))]
            fn e() {}
            #[cfg(any(all(feature = "postgres", feature = "x"), feature = "y", not(feature = "postgres")))]
            fn f() {}
            ''', '''
            #[cfg(feature = "sqlite")]
            fn a() {}
            #[cfg(feature = "sqlite")]
            fn b() {}
            #[cfg(all(test, feature = "sqlite"))]
            fn c() {}
            #[cfg(not(feature = "sqlite"))]
            fn e() {}
            fn f() {}
            ''')

    def test_nested_any_all_not(self):
        self.eq('''
            #[cfg(all(any(feature = "postgres", feature = "a"), not(all(feature = "b", not(feature = "postgres")))))]
            fn a() {}
            #[cfg(any(all(feature = "postgres", feature = "b"), all(feature = "c", not(feature = "postgres"))))]
            fn b() {}
            #[cfg(all(feature = "postgres", not(feature = "ceg-under-test")))]
            fn c() {}
            ''', '''
            #[cfg(all(feature = "a", not(feature = "b")))]
            fn a() {}
            #[cfg(feature = "c")]
            fn b() {}
            ''')

    def test_unrelated_cfgs_are_left_alone(self):
        src = d('''
            #[cfg(all(test, unix, target_os = "linux"))]
            fn a() {}
            #[cfg(any(feature = "sqlite", feature = "ceg"))]
            fn b() {}
            ''')
        self.assertEqual(cut(src), src)

    def test_cfg_attr(self):
        self.eq('''
            #[cfg_attr(feature = "postgres", derive(Debug, Clone))]
            struct A;
            #[cfg_attr(not(feature = "postgres"), derive(Debug), derive(Clone))]
            struct B;
            #[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
            struct C;
            #[cfg_attr(any(feature = "postgres", feature = "sqlite"), derive(Debug))]
            struct D;
            ''', '''
            struct A;
            #[derive(Debug)]
            #[derive(Clone)]
            struct B;
            #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
            struct C;
            #[cfg_attr(feature = "sqlite", derive(Debug))]
            struct D;
            ''')

    def test_cfg_macro(self):
        self.eq('''
            fn f() {
                if cfg!(feature = "postgres") { a() }
                if cfg!(not(feature = "postgres")) { b() }
                if cfg!(any(feature = "postgres", feature = "sqlite")) { c() }
                let x = cfg!(test);
            }
            ''', '''
            fn f() {
                if false { a() }
                if true { b() }
                if cfg!(feature = "sqlite") { c() }
                let x = cfg!(test);
            }
            ''')

    def test_inner_attributes(self):
        self.eq('''
            #![cfg(any(feature = "postgres", feature = "sqlite"))]
            #![cfg_attr(not(any(feature = "sqlite", feature = "postgres")), allow(dead_code))]
            //! docs
            fn f() {}
            ''', '''
            #![cfg(feature = "sqlite")]
            #![cfg_attr(not(feature = "sqlite"), allow(dead_code))]
            //! docs
            fn f() {}
            ''')

    def test_inner_attribute_true_is_removed(self):
        self.eq('''
            #![cfg(not(feature = "postgres"))]
            fn f() {}
            ''', '''
            fn f() {}
            ''')

    def test_inner_attribute_false_deletes_the_file(self):
        fc = cf.FileCut('#![cfg(feature = "postgres")]\nfn f() {}\n', {"postgres": False}, "t.rs")
        fc.run()
        self.assertTrue(fc.delete_file)

    def test_inner_attribute_false_in_an_inline_mod(self):
        self.eq('''
            mod a {
                #![cfg(feature = "postgres")]
                fn f() {}
            }
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_idempotent(self):
        src = d('''
            #[cfg(feature = "postgres")]
            fn a() {}
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            fn b() { if cfg!(feature = "postgres") {} }
            ''')
        once = cut(src)
        self.assertEqual(cut(once), once)


class Lexing(unittest.TestCase):
    def eq(self, src, want, **kw):
        self.assertEqual(cut(d(src), **kw), d(want))

    def test_braces_in_strings_comments_and_chars(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            fn a() {
                let s = "}}} #[cfg(feature = \\"x\\")] {";
                let c = '}';
                let d = '{';
                // } } }
                /* } /* nested } */ } */
            }
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_raw_strings(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            fn a() {
                let s = r#"}" #[cfg(feature = "postgres")] {"#;
                let t = r"}";
                let u = br##"}"# }"##;
            }
            fn keep() {}
            ''', '''
            fn keep() {}
            ''')

    def test_word_cfg_in_strings_and_comments_is_not_touched(self):
        src = d('''
            // #[cfg(feature = "postgres")] in a comment
            /// #[cfg(feature = "postgres")] in a doc
            fn f() {
                let s = "#[cfg(feature = \\"postgres\\")] cfg!(feature = \\"postgres\\")";
                let r = r#"cfg!(feature = "postgres")"#;
            }
            ''')
        self.assertEqual(cut(src), src)

    def test_lifetimes_are_not_chars(self):
        self.eq('''
            #[cfg(feature = "postgres")]
            fn a<'a, 'b>(x: &'a str, y: &'b str) -> &'a str { x }
            fn keep<'a>(x: &'a str) {}
            ''', '''
            fn keep<'a>(x: &'a str) {}
            ''')

    def test_macro_rules_body(self):
        self.eq('''
            macro_rules! m {
                ($x:expr) => {
                    #[cfg(feature = "postgres")]
                    fn pg() { println!("cfg } {"); }
                    #[cfg(any(feature = "postgres", feature = "sqlite"))]
                    fn both() { $x }
                };
            }
            ''', '''
            macro_rules! m {
                ($x:expr) => {
                    #[cfg(feature = "sqlite")]
                    fn both() { $x }
                };
            }
            ''')

    def test_attribute_arguments_that_look_like_code(self):
        src = d('''
            #[derive(Debug)]
            #[serde(rename = "postgres")]
            #[doc = "cfg(feature = \\"postgres\\")"]
            struct S;
            ''')
        self.assertEqual(cut(src), src)


def tree(files):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    return root


def rd(root, rel):
    with open(os.path.join(root, rel)) as f:
        return f.read()


def exists(root, rel):
    return os.path.exists(os.path.join(root, rel))


def run_tool(root, *args):
    return subprocess.run([sys.executable, TOOL, "--root", root, "--dirty", "--no-fmt"] + list(args),
                          capture_output=True, text=True)


class Modules(unittest.TestCase):
    def test_removed_mod_takes_file_and_folder(self):
        root = tree({
            "src/lib.rs": '#[cfg(feature = "postgres")]\nmod pg;\nmod keep;\n',
            "src/pg.rs": "mod sub;\n",
            "src/pg/sub.rs": "fn a() {}\n",
            "src/keep.rs": "fn b() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        r = run_tool(root, "--false", "postgres")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(exists(root, "src/pg.rs"))
        self.assertFalse(exists(root, "src/pg"))
        self.assertTrue(exists(root, "src/keep.rs"))
        self.assertEqual(rd(root, "src/lib.rs"), "mod keep;\n")

    def test_mod_rs_folder_layout(self):
        root = tree({
            "src/lib.rs": '#[cfg(feature = "postgres")]\nmod pg;\n',
            "src/pg/mod.rs": "mod sub;\n",
            "src/pg/sub.rs": "fn a() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres")
        self.assertFalse(exists(root, "src/pg"))

    def test_a_mod_line_that_stays_keeps_the_path(self):
        root = tree({
            "src/lib.rs": '#[cfg(feature = "postgres")]\n#[path = "shared.rs"]\nmod a;\n#[path = "shared.rs"]\nmod b;\n',
            "src/shared.rs": "fn a() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres")
        self.assertTrue(exists(root, "src/shared.rs"))
        self.assertEqual(rd(root, "src/lib.rs"), '#[path = "shared.rs"]\nmod b;\n')

    def test_path_attribute_of_a_removed_mod(self):
        root = tree({
            "tests/x.rs": '#[cfg(feature = "postgres")]\n#[path = "common/pg.rs"]\nmod pg;\n',
            "tests/common/pg.rs": "fn a() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres")
        self.assertFalse(exists(root, "tests/common/pg.rs"))

    def test_inner_false_deletes_file_and_its_mod_line(self):
        root = tree({
            "src/lib.rs": "mod a;\nmod b;\n",
            "src/a.rs": '#![cfg(feature = "postgres")]\nfn x() {}\n',
            "src/b.rs": "fn y() {}\n",
            "tests/t.rs": '#![cfg(feature = "postgres")]\nfn z() {}\n',
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres")
        self.assertFalse(exists(root, "src/a.rs"))
        self.assertFalse(exists(root, "tests/t.rs"))
        self.assertEqual(rd(root, "src/lib.rs"), "mod b;\n")

    def test_every_mod_line_that_names_a_file_deleted_by_its_inner_attribute_goes(self):
        root = tree({
            "tests/a.rs": '#[path = "common/pg.rs"]\nmod pg;\nfn a() {}\n',
            "tests/b.rs": 'mod x;\n#[path = "common/pg.rs"]\nmod pg;\nfn b() {}\n',
            "tests/c.rs": '#[path = "common/pg.rs"]\nmod pg;\n',
            "tests/common/pg.rs": '#![cfg(feature = "postgres")]\nfn a() {}\n',
            "tests/x.rs": "fn x() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres")
        self.assertFalse(exists(root, "tests/common/pg.rs"))
        self.assertEqual(rd(root, "tests/a.rs"), "fn a() {}\n")
        self.assertEqual(rd(root, "tests/b.rs"), "mod x;\nfn b() {}\n")
        self.assertEqual(rd(root, "tests/c.rs"), "")

    def test_keep_gate_keeps_the_file_and_cuts_its_body(self):
        root = tree({
            "tests/both.rs": '#![cfg(all(feature = "sqlite", feature = "postgres"))]\n'
                             '#[test]\nfn a_sqlite() {}\n'
                             '#[cfg(feature = "postgres")]\n#[test]\nfn a_postgres() {}\n',
            "tests/other.rs": '#![cfg(all(feature = "sqlite", feature = "postgres"))]\nfn z() {}\n',
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        run_tool(root, "--false", "postgres", "--keep-gate", "tests/both.rs")
        self.assertEqual(rd(root, "tests/both.rs"),
                         '#![cfg(feature = "sqlite")]\n#[test]\nfn a_sqlite() {}\n')
        self.assertFalse(exists(root, "tests/other.rs"))
        before = rd(root, "tests/both.rs")
        run_tool(root, "--false", "postgres", "--keep-gate", "tests/both.rs")
        self.assertEqual(rd(root, "tests/both.rs"), before)

    def test_a_file_deleted_with_another_feature_in_its_gate_is_named(self):
        files = {
            "tests/both.rs": '#![cfg(all(feature = "sqlite", feature = "postgres"))]\nfn z() {}\n',
            "tests/only.rs": '#![cfg(feature = "postgres")]\nfn y() {}\n',
            "Cargo.toml": "[package]\nname = \"x\"\n",
        }
        for extra in (("--check",), ()):
            root = tree(files)
            r = run_tool(root, "--false", "postgres", *extra)
            warned = [l for l in r.stdout.splitlines() if l.startswith("WARNING: tests/both.rs")]
            self.assertEqual(len(warned), 1, r.stdout)
            self.assertIn("sqlite", warned[0])
            self.assertNotIn("tests/only.rs is deleted although", r.stdout)

    def test_check_changes_nothing(self):
        root = tree({
            "src/lib.rs": '#[cfg(feature = "postgres")]\nmod pg;\n',
            "src/pg.rs": "fn a() {}\n",
            "Cargo.toml": "[package]\nname = \"x\"\n",
        })
        r = run_tool(root, "--false", "postgres", "--check")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(exists(root, "src/pg.rs"))
        self.assertIn('cfg(feature = "postgres")', r.stdout)

    def test_second_run_changes_nothing(self):
        root = tree({
            "src/lib.rs": '#[cfg(feature = "postgres")]\nmod pg;\n#[cfg(any(feature = "postgres", feature = "sqlite"))]\nfn a() {}\n',
            "src/pg.rs": "fn a() {}\n",
            "Cargo.toml": '[package]\nname = "x"\n\n[features]\npostgres = ["dep:pg"]\nsqlite = []\n\n[dependencies]\npg = { version = "1", optional = true }\n',
        })
        run_tool(root, "--false", "postgres")
        before = {p: rd(root, p) for p in ("src/lib.rs", "Cargo.toml")}
        run_tool(root, "--false", "postgres")
        after = {p: rd(root, p) for p in ("src/lib.rs", "Cargo.toml")}
        self.assertEqual(before, after)


class CargoToml(unittest.TestCase):
    def go(self, toml, *args, files=None):
        f = {"Cargo.toml": toml, "src/lib.rs": "fn a() {}\n"}
        f.update(files or {})
        root = tree(f)
        r = run_tool(root, *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        return rd(root, "Cargo.toml"), root

    def test_feature_implied_feature_dependency_and_tables(self):
        toml = textwrap.dedent('''
            [package]
            name = "x"

            [features]
            default = []
            # needs pg
            postgres = ["host", "dep:tokio-postgres", "dep:siphasher"]
            pyo3 = ["_ffi", "postgres"]
            sqlite = ["dep:rusqlite", "dep:siphasher"]
            both = ["sqlite", "postgres"]
            long = [
                "sqlite",
                "postgres",
            ]

            [dependencies]
            # the client
            tokio-postgres = { version = "0.7", optional = true }
            siphasher = { version = "1", optional = true }
            rusqlite = { version = "0.3", optional = true }

            [[bench]]
            name = "pgbench"
            required-features = ["postgres"]

            [[bench]]
            name = "both"
            required-features = ["sqlite", "postgres"]

            [[bench]]
            name = "sq"
            required-features = ["sqlite"]
            ''').lstrip("\n")
        out, root = self.go(toml, "--false", "postgres", "--false", "pyo3", files={
            "benches/pgbench.rs": "fn main() {}\n", "benches/both.rs": "fn main() {}\n",
            "benches/sq.rs": "fn main() {}\n"})
        self.assertNotIn("tokio-postgres", out)
        self.assertNotIn("pyo3", out)
        self.assertNotIn("pgbench", out)
        self.assertNotIn('name = "both"', out)
        self.assertIn('siphasher = { version = "1", optional = true }', out)
        self.assertIn('both = ["sqlite"]', out)
        self.assertIn('    "sqlite",\n]', out)
        self.assertIn('name = "sq"', out)
        self.assertNotIn("the client", out)
        self.assertFalse(exists(root, "benches/pgbench.rs"))
        self.assertFalse(exists(root, "benches/both.rs"))
        self.assertTrue(exists(root, "benches/sq.rs"))

    def test_dependency_kept_when_another_feature_uses_it(self):
        toml = textwrap.dedent('''
            [package]
            name = "x"

            [features]
            postgres = ["dep:shared"]
            other = ["dep:shared"]

            [dependencies]
            shared = { version = "1", optional = true }
            ''').lstrip("\n")
        out, _ = self.go(toml, "--false", "postgres")
        self.assertIn("shared = {", out)
        self.assertNotIn("postgres", out)

    def test_test_table_whose_file_goes_is_removed(self):
        toml = textwrap.dedent('''
            [package]
            name = "x"

            [[test]]
            name = "t"
            path = "tests/t.rs"
            ''').lstrip("\n")
        out, root = self.go(toml, "--false", "postgres",
                            files={"tests/t.rs": '#![cfg(feature = "postgres")]\n'})
        self.assertNotIn("[[test]]", out)

    def test_true_feature_leaves_required_features(self):
        toml = textwrap.dedent('''
            [package]
            name = "x"

            [[bench]]
            name = "b"
            required-features = ["sqlite", "host"]
            ''').lstrip("\n")
        out, _ = self.go(toml, "--true", "host", files={"benches/b.rs": "fn main() {}\n"})
        self.assertIn('required-features = ["sqlite"]', out)


class Cli(unittest.TestCase):
    def test_refuses_a_dirty_tree(self):
        root = tree({"Cargo.toml": "[package]\nname = \"x\"\n", "src/lib.rs": ""})
        subprocess.run(["git", "init", "-q"], cwd=root)
        r = subprocess.run([sys.executable, TOOL, "--root", root, "--false", "postgres"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("uncommitted", r.stderr)

    def test_a_feature_cannot_be_both(self):
        r = subprocess.run([sys.executable, TOOL, "--false", "a", "--true", "a", "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
