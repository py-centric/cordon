# cordon serve

> Start the axum HTTP control plane and web dashboard.
> More information: <https://github.com/pycentric/cordon>.

- Serve on loopback:
`cordon serve --host {{127.0.0.1}} --port {{8095}}`

- Serve on all interfaces:
`cordon serve --host {{0.0.0.0}} --port {{8095}}`

- Require a bearer token through the environment:
`CORDON_API_TOKEN={{token}} cordon serve --host {{127.0.0.1}} --port {{8095}}`

- Inspect the API schema:
`curl http://{{127.0.0.1}}:{{8095}}/openapi.json`
