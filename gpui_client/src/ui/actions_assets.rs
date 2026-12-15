//! Image, snapshot, preset, and MicroVM form actions.

use crate::api::ImageInfo;

use super::{CordonApp, Field, PanelTab, SimulatorPreset};

impl CordonApp {
    /// Applies a selected backend or disk mode.
    pub(crate) fn set_select(&mut self, field: Field, value: String) {
        self.set_text(field, value);
        if field == Field::VmBackend || field == Field::VmDisk {
            let backend = self.text(Field::VmBackend);
            let disk = self.text(Field::VmDisk);
            if backend == "krun" && disk != "virtio-fs-live" {
                self.set_text(Field::VmDisk, "virtio-fs-live");
            } else if (backend == "firecracker" && disk == "virtio-fs-live")
                || (backend == "qemu-microvm" && disk == "snapshot-restore")
            {
                self.set_text(Field::VmDisk, "ephemeral-tmpfs");
            }
        }
    }

    /// Applies an image path to the matching MicroVM field.
    pub(crate) fn apply_image(&mut self, image: &ImageInfo) {
        self.form.microvm_enabled = true;
        if image.kind == "kernel" {
            self.set_text(Field::VmKernel, image.path.clone());
        } else {
            self.set_text(Field::VmRootfs, image.path.clone());
        }
        self.tab = PanelTab::Images;
    }

    /// Configures the form to restore a named snapshot.
    pub(crate) fn apply_snapshot(&mut self, name: &str) {
        self.form.microvm_enabled = true;
        self.set_text(Field::VmSnapshot, name.to_owned());
        self.set_text(Field::VmDisk, "snapshot-restore");
        self.set_text(Field::VmBackend, "firecracker");
        self.tab = PanelTab::Snapshots;
    }

    /// Toggles the MicroVM block.
    pub(crate) fn toggle_microvm(&mut self, enabled: bool) {
        self.form.microvm_enabled = enabled;
    }

    /// Applies an L7 simulator preset.
    pub(crate) fn apply_preset(&mut self, preset: SimulatorPreset) {
        let (url, method, body) = preset.values();
        self.set_text(Field::SimUrl, url);
        self.set_text(Field::SimMethod, method);
        self.set_text(Field::SimBody, body);
    }
}
