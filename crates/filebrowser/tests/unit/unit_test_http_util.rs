use super::*;

#[test]
fn query_param_extracts_value() {
    let query = "a=1&b=hello%20world&c=";
    assert_eq!(query_param(query, "a"), Some("1".to_string()));
    assert_eq!(query_param(query, "b"), Some("hello world".to_string()));
    assert_eq!(query_param(query, "c"), Some("".to_string()));
    assert_eq!(query_param(query, "d"), None);
}

#[test]
fn query_param_decodes_plus_as_space_but_keeps_encoded_plus() {
    assert_eq!(query_param("x=plus+test", "x"), Some("plus test".to_string()));
    assert_eq!(query_param("x=a%2Bb", "x"), Some("a+b".to_string()));
    assert_eq!(query_param("x=a+b%2Bc", "x"), Some("a b+c".to_string()));
}

#[test]
fn percent_decode_handles_utf8_and_malformed_escapes() {
    assert_eq!(percent_decode("%41%42%43"), "ABC");
    assert_eq!(percent_decode("%C3%A9.txt"), "é.txt");
    assert_eq!(percent_decode("plus+test"), "plus+test");
    assert_eq!(percent_decode("bad%2"), "bad%2");
    assert_eq!(percent_decode("bad%zz"), "bad%zz");
}

#[test]
fn query_param_non_ascii_roundtrip_and_malformed_percent() {
    assert_eq!(query_param("name=%C3%A9.txt", "name"), Some("é.txt".to_string()));
    assert_eq!(query_param("name=%zz.txt", "name"), Some("%zz.txt".to_string()));
}
