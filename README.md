# quadpod

quadpod is a personal data server. Applications store your data on it over HTTP: `PUT` a
document, `GET` it back. You decide who may read what, and the application does not get a
say. It implements [Solid](https://solidproject.org/), an open specification for exactly
that: your data is kept in one place you control, and apps come to it instead of keeping
their own copy.

It is a single Rust binary that embeds [Oxigraph](https://github.com/oxigraph/oxigraph), an
RDF quad store, over RocksDB.

## How it differs from other Solid servers

Most Solid servers keep resources as files in a directory tree. quadpod keeps them in one
quad store:

- **A resource is a named graph.** The whole pod is one dataset, so a question that spans
  resources is one query.
- **Access control is stored in the same dataset.** ACLs are graphs beside the data they
  govern, and the server keeps its bookkeeping in graphs no request path can name.
- **Blobs live beside the graphs.** Images and PDFs are stored byte for byte in a blob store
  and described by triples the server owns. RDF is stored parsed, so prefixes and comments
  in a Turtle body do not survive a round trip.
- **A URL is an identity.** `/foo` and `/foo.ttl` are two resources. Format comes from
  `Content-Type` and `Accept`, never from a suffix.
- **Strict where Solid allows a choice.** `PATCH` is N3 Patch only, and authentication is
  DPoP-bound Solid-OIDC only; a plain `Bearer` token is refused.

Beyond Solid, it brings the RDF tooling a quad store makes possible:

- **SHACL validation, opt-in per container.** A container binds a shape, and writes into it
  are validated against that shape.
- **RDF 1.2** on the wire.
- **Its own identity provider** that logs the owner in to browser apps.
- **Planned:** a read-only SPARQL endpoint, materialized OWL reasoning, and convergent writes
  from offline clients. The [issue tracker](https://github.com/aleph-garden/quadpod/issues)
  holds their state.

## Try it

> **Before 1.0, and nothing here is stable.** Any interface can change in any release. There
> is no released binary and no container image. Don't put data in it that you cannot afford
> to lose.

Build with Nix. Oxigraph needs bindgen and libclang, which the flake provides, so a bare
`cargo build` outside `nix develop` fails.

```sh
nix build            # the binary lands at result/bin/quadpod
```

Writing needs a Solid-OIDC identity provider. The pod's own one logs in its owner only, so
for anything else point the pod at an issuer you run, with `--trusted-issuer`. Without that
flag the pod trusts every issuer. `conformance/run.sh` stands up a Community Solid Server
for this and is the shortest path to a working setup.

```sh
quadpod \
  --base-uri http://localhost:3000/ \
  --owner-webid https://you.example/profile/card#me \
  --trusted-issuer https://your-idp.example \
  --rdf-store rocksdb:/var/lib/quadpod/store \
  --blob-store local:/var/lib/quadpod/blobs
```

Both stores default to `memory`; leave out `--rdf-store` and `--blob-store`, and a restart
loses everything.

Write a document as Turtle and read it back as JSON-LD:

```sh
curl -X PUT http://localhost:3000/greeting \
  -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" \
  -H 'Content-Type: text/turtle' \
  --data '<#it> <http://www.w3.org/2000/01/rdf-schema#label> "hello" .'

curl http://localhost:3000/greeting \
  -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" \
  -H 'Accept: application/ld+json'
```

One interop trap: the pod serves the ACL for `/foo` at `/.aux/foo.acl`, not beside it. A
client that writes `/foo.acl` instead of following `Link: rel="acl"` gets a `201` and no
access control.
