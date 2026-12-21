# @askmi/eid-issuer-connector

**Status:** prototype — simulator; real connectors are stubs

## What it is

Connector for German eID issuers. Default mode is a simulator that issues SD-JWT VCs with real crypto; `ausweisapp2` and `eidas` modes are stubs (file header).

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `EIDIssuerConnector`, `computeAge`, `isOver18`, types

## Used by

integration-tests only (tests).

## Depends on

none

## Limits and open points

- No real AusweisApp2 or eIDAS integration.

## Not for

Any claim of eID integration.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- `sdjwt-vc-issue`
