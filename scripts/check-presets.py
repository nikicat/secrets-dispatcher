#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["graphql-core==3.3.2", "httpx==0.29.0", "pydantic==2.14.4", "pyyaml==6.0.4"]
# ///
"""Checks docs/presets against the services' published specs (ADR 0019).

For GitHub, it checks that the REST spec has each operation's method and path,
and that a path parameter the spec marks x-multi-segment is written {name*}.
It also checks that the spec's operation id for them matches the operation's
name, that the GraphQL schema has each mutation, and that the preset declares
every operation of the REST spec and every mutation of the schema. Each REST
write whose spec gives it a JSON body must show some of its fields, and each
generated mutation its input's fields. The node lookup's query must follow
the schema and select the url of every node that has one. It reports a REST
operation that can never match, because an earlier operation matches all of
its requests. Since the first match decides, a path that ends in {name*} hides
the bare prefix after it (ADR 0019). The git and OAuth endpoints on github.com,
GraphQL queries and the names of graphql.* operations are not checked, nor are
the REST APIs in preview, which the spec does not have yet. For Slack, it
checks that each method has a page in Slack's method reference and that the
name is the method.

Prints each problem and exits 1 when it prints any. Needs network access and uv.

With --write, it first edits the GitHub preset. It adds the REST operations and
mutations that the preset lacks, except a mutation whose input has no required
ID. It sets the show list of each one-line REST write and each generated
mutation to the fields of its body or input, except secret and bulk ones.

    scripts/check-presets.py [--write]
"""

from presets.cli import main

if __name__ == "__main__":
    main(__doc__)
