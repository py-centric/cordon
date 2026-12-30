//! Tests for the locale catalog.

use super::*;

#[test]
fn overlays_have_no_unknown_keys_and_every_key_resolves() {
    for (key, _) in AF.iter().chain(ZU.iter()).chain(VE.iter()).chain(ES.iter()) {
        assert!(
            super::lookup::lookup(EN, key).is_some(),
            "unknown overlay key: {key}"
        );
    }
    for (key, value) in EN {
        assert!(!value.is_empty(), "empty English value for {key}");
        for locale in [Locale::En, Locale::Af, Locale::Zu, Locale::Ve, Locale::Es] {
            assert!(!tr(locale, key).is_empty(), "missing {key} for {locale:?}");
        }
    }
}

#[test]
fn locales_cycle_and_known_keys_translate() {
    assert_eq!(Locale::En.next(), Locale::Af);
    assert_eq!(Locale::Af.next(), Locale::Zu);
    assert_eq!(Locale::Zu.next(), Locale::Ve);
    assert_eq!(Locale::Ve.next(), Locale::Es);
    assert_eq!(Locale::Es.next(), Locale::En);
    assert_eq!(Locale::En.code(), "EN");
    assert_eq!(Locale::Ve.code(), "VE");
    assert_eq!(Locale::Es.code(), "ES");
    assert_eq!(tr(Locale::En, "nav.gates"), "5-Gate Rail");
    assert_eq!(tr(Locale::Af, "nav.gates"), "5-Hek Argitektuur");
    assert_eq!(tr(Locale::Zu, "nav.gates"), "Umgudu Wamasango Ayi-5");
    assert_eq!(tr(Locale::Ve, "nav.gates"), "Ndila ya Dzikhondo dza 5");
    assert_eq!(tr(Locale::Es, "nav.gates"), "Carril de 5 Compuertas");
    assert_eq!(tr(Locale::Af, "toolbar.run"), "Hardloop");
    assert_eq!(tr(Locale::Af, "missing.key"), "missing.key");
}
