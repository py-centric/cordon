# cordon shell

> Launch an interactive sandboxed Bash shell.
> More information: <https://github.com/pycentric/cordon>.

- Open a shell in a workspace:
`cordon shell --profile {{ai-agent}} --workspace {{path/to/workspace}}`

- Open an offline shell:
`cordon shell --offline --profile {{airgapped}}`

- Open a shell with an extra read-only mount:
`cordon shell --workspace {{path/to/workspace}} --volume {{path/to/data}}:ro`

- Print the prepared shell command without spawning it:
`cordon shell --profile {{untrusted-code}} --dry-run`
