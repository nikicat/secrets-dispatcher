#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx==0.29.0", "pydantic==2.14.4", "pyyaml==6.0.4"]
# ///
"""Checks docs/presets against the services' published specs (ADR 0019).

For GitHub, it checks that the REST spec has each operation's method and path,
and that a path parameter the spec marks x-multi-segment is written {name*}.
It also checks that the spec's operation id for them matches the operation's
name, that the GraphQL schema has each mutation, and that the preset declares
every operation of the REST spec, and that each REST write whose spec gives
it a JSON body shows some of its fields. It reports a REST operation that an
earlier one takes all the requests of, since the first match decides, as a
trailing {name*} does a bare prefix's (ADR 0019). The git and OAuth
endpoints on github.com, GraphQL queries and the names of graphql.*
operations are not checked, nor are the REST APIs in preview, which the spec
does not have yet. For Slack, it checks that each method has a page
in Slack's method reference and that the name is the method.

Prints each problem and exits 1 when it prints any. With --write, it first adds
the REST operations that the GitHub preset lacks, and sets each one-line REST
write's show list to the fields of its body, except secret and bulk ones. Needs
network access and uv.

    scripts/check-presets.py [--write]
"""

from presets.cli import main

if __name__ == "__main__":
    main(__doc__)
