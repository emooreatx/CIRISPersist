//! Each class of an error has an exception of its own, with the words of the error.
use pyo3::prelude::*;

use super::{raise, Conflict, ErrorClass, NotFound, Permanent, PersistError, Transient};

#[test]
fn each_class_is_an_exception_of_its_own() {
    Python::initialize();
    Python::attach(|py| {
        for class in [
            ErrorClass::NotFound,
            ErrorClass::Conflict,
            ErrorClass::Transient,
            ErrorClass::Permanent,
        ] {
            let e = raise(class, "what it says".into());
            let is = [
                e.is_instance_of::<NotFound>(py),
                e.is_instance_of::<Conflict>(py),
                e.is_instance_of::<Transient>(py),
                e.is_instance_of::<Permanent>(py),
            ];
            let mut expected = [false; 4];
            expected[class as usize] = true;
            assert_eq!(is, expected, "{class:?}");
            assert!(e.is_instance_of::<PersistError>(py));
            assert_eq!(e.value(py).to_string(), "what it says");
        }
    });
}
