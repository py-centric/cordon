# cordon config

> Manage reproducible Cordonfile, Cordonfile.toml, and cordon.json configurations.
> More information: <https://github.com/pycentric/cordon>.

- List built-in templates:
`cordon config list-templates`

- Scaffold an OpenCode configuration:
`cordon config init --template {{opencode}} --output {{path/to/Cordonfile}}`

- Validate a configuration and preview its plan:
`cordon config validate {{path/to/Cordonfile}}`

- Validate a TOML configuration:
`cordon config validate {{path/to/Cordonfile.toml}}`

- Validate a JSON configuration:
`cordon config validate {{path/to/cordon.json}}`
