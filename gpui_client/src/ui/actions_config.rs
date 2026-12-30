//! Config validation, normalization, and template materialization.

use gpui::Context;

use super::{CordonApp, Field, PanelTab};
use crate::api::Template;

impl CordonApp {
    pub(crate) fn validate_config(&mut self, cx: &mut Context<Self>) {
        self.sync_form();
        let content = self.text(Field::Config);
        if content.trim().is_empty() {
            self.error = Some(self.t("config.empty").to_owned());
            return;
        }
        let format = self.text(Field::ConfigFormat);
        let workspace = self.text(Field::Workspace);
        let command = match crate::form::parse_command_line(&self.text(Field::Command)) {
            Ok(command) => command,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        self.spawn_action(
            cx,
            move |api| api.config_validate(&content, &format, &workspace, &command),
            |app, _cx, validation| {
                app.operations.validation = Some(validation);
                app.status = app.t("config.valid").to_owned();
                app.tab = PanelTab::Builder;
            },
        );
    }

    pub(crate) fn normalize_config(&mut self, output: &str, cx: &mut Context<Self>) {
        self.sync_form();
        let content = self.text(Field::Config);
        let format = self.text(Field::ConfigFormat);
        let workspace = self.text(Field::Workspace);
        let command =
            crate::form::parse_command_line(&self.text(Field::Command)).unwrap_or_default();
        let output = output.to_owned();
        let request_output = output.clone();
        self.spawn_action(
            cx,
            move |api| {
                api.config_normalize(&content, &format, &request_output, &workspace, &command)
            },
            move |app, _cx, value| {
                if let Some(content) = value
                    .get("config_content")
                    .and_then(serde_json::Value::as_str)
                {
                    app.set_text(Field::Config, content);
                    app.set_text(Field::ConfigFormat, output.clone());
                    app.operations.validation = Some(value);
                    app.status = app.t("config.normalized").to_owned();
                }
            },
        );
    }

    pub(crate) fn load_schema(&mut self, cx: &mut Context<Self>) {
        self.spawn_action(
            cx,
            |api| api.config_schema(),
            |app, _cx, schema| {
                app.operations.schema = Some(schema);
                app.status = app.t("config.schema_loaded").to_owned();
            },
        );
    }

    pub(crate) fn load_template(&mut self, template: &Template, cx: &mut Context<Self>) {
        let slug = template.slug.clone();
        let format = self.text(Field::ConfigFormat);
        let format = if format == "cordonfile" || format == "toml" || format == "json" {
            format
        } else {
            "cordonfile".to_owned()
        };
        let request_format = format.clone();
        self.spawn_action(
            cx,
            move |api| api.template_content(&slug, &request_format),
            move |app, _cx, content| {
                app.set_text(Field::Config, content);
                app.set_text(Field::ConfigFormat, format.clone());
                app.status = app.t("config.template_loaded").to_owned();
                app.tab = PanelTab::Builder;
            },
        );
    }
}
