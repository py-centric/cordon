//! Structured Cordonfile builder actions.

use gpui::Context;

use super::{CordonApp, Field};

impl CordonApp {
    /// Adds the current builder input to the selected directive list.
    pub(crate) fn add_builder_entry(&mut self, _cx: &mut Context<Self>) {
        let input = self.text(Field::BuilderInput);
        let directive = self.builder_directive;
        if let Err(error) = self.builder.push(directive, &input) {
            self.error = Some(error);
            return;
        }
        self.set_text(Field::BuilderInput, "");
        self.status = self.t("builder.added").to_owned();
        self.error = None;
    }

    /// Removes one builder entry.
    pub(crate) fn remove_builder_entry(
        &mut self,
        directive: crate::cordonfile_builder::BuilderDirective,
        index: usize,
        _cx: &mut Context<Self>,
    ) {
        self.builder.remove(directive, index);
        self.status = self.t("builder.removed").to_owned();
    }

    /// Generates a Cordonfile from the structured draft.
    pub(crate) fn generate_cordonfile(&mut self, _cx: &mut Context<Self>) {
        if self.form.microvm_enabled {
            self.error = Some(self.t("builder.microvm_conflict").to_owned());
            return;
        }
        self.sync_form();
        if !self.form.config_content.trim().is_empty() {
            if !self.form.config_format.eq_ignore_ascii_case("cordonfile") {
                self.error = Some(
                    "Keep raw mode: the builder cannot safely replace another config format"
                        .to_owned(),
                );
                return;
            }
            if let Err(error) =
                crate::cordonfile_builder::CordonfileDraft::parse(&self.form.config_content)
            {
                self.error = Some(error);
                return;
            }
        }
        self.builder.profile = self.form.profile.clone();
        self.builder.name = self.form.name.clone();
        self.builder.workspace = self.form.workspace.clone();
        if self.builder.cmd.is_empty() {
            match crate::form::parse_command_line(&self.form.command) {
                Ok(command) => self.builder.cmd = command,
                Err(error) => {
                    self.error = Some(error);
                    return;
                }
            }
        }
        let rendered = match self.builder.render_checked() {
            Ok(rendered) => rendered,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        self.set_text(Field::ConfigFormat, "cordonfile");
        self.set_text(Field::Config, rendered);
        if !self.builder.cmd.is_empty() {
            let command = crate::form::join_command(&self.builder.cmd);
            self.set_text(Field::Command, command);
        }
        self.status = self.t("builder.generated").to_owned();
        self.error = None;
    }

    /// Loads supported directives from the current Cordonfile text.
    pub(crate) fn load_builder_from_config(&mut self, _cx: &mut Context<Self>) {
        match crate::cordonfile_builder::CordonfileDraft::parse(&self.text(Field::Config)) {
            Ok(draft) => {
                self.builder = draft;
                self.status = self.t("builder.loaded").to_owned();
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }
}
