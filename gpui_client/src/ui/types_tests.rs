//! Tests for workbench field and tab types.

use super::*;

#[test]
fn simulator_fields_are_disjoint_from_sandbox_fields() {
    for field in Field::SIM_ALL {
        assert!(field.is_simulator());
        assert!(!Field::ALL.contains(&field));
        assert!(!field.label_key().is_empty());
        assert!(field.label_key().starts_with("field."));
    }
    for field in Field::ALL {
        assert!(!field.is_simulator());
        assert!(field.label_key().starts_with("field."));
    }
}

#[test]
fn field_flags_and_tab_keys_are_complete() {
    assert!(Field::Config.multiline());
    assert!(Field::SimBody.multiline());
    assert!(!Field::Name.multiline());
    for field in [
        Field::VmBackend,
        Field::VmCpus,
        Field::VmMemory,
        Field::VmDisk,
        Field::VmKernel,
        Field::VmRootfs,
        Field::VmSnapshot,
        Field::VmDiskIops,
        Field::VmDiskMib,
        Field::VmNetMbit,
    ] {
        assert!(field.is_microvm());
    }
    assert!(!Field::Name.is_microvm());
    for tab in PanelTab::ALL {
        assert!(tab.key().starts_with("nav."));
    }
}

#[test]
fn simulator_presets_are_well_formed() {
    for preset in [
        SimulatorPreset::AllowLlm,
        SimulatorPreset::BlockDoh,
        SimulatorPreset::BlockPyPi,
        SimulatorPreset::BlockSecret,
    ] {
        let (url, method, body) = preset.values();
        assert!(url.starts_with("https://"));
        assert!(!method.is_empty());
        assert_eq!(method, method.to_uppercase());
        assert!(preset.label_key().starts_with("sim.preset_"));
        if preset == SimulatorPreset::BlockSecret {
            assert!(body.contains("Authorization: Bearer "));
        }
    }
}

#[test]
fn confirmation_prompts_substitute_the_target() {
    let prompt = ConfirmAction::DeleteSandbox("sandbox-1".to_owned()).prompt(Locale::En);
    assert!(prompt.contains("sandbox-1"));
    assert!(!prompt.contains("{}"));
    let prompt = ConfirmAction::DiscardAndNew.prompt(Locale::Af);
    assert!(!prompt.is_empty());
}
