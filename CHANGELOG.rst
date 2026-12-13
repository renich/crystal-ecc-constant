=========
Changelog
=========

All notable changes to this project will be documented in this file.

The format is based on `Keep a Changelog <https://keepachangelog.com/en/1.1.0/>`__,
and this project adheres to `Semantic Versioning <https://semver.org/spec/v2.0.0.html>`__.

[Unreleased]
============

[0.2.3] - 2026-12-13
====================

.. rubric:: Added

- Added ``PrivateKeyPointer#clone_guarded`` for direct guarded-page duplication without Crystal GC-heap staging, fulfilling ``[FUNC-009]`` and ``[TECH-009]``.
- Added ``SharedSecret#to_secure_buffer`` and ``SharedSecret#consume_guarded`` for single-use guarded ownership transfer with deterministic disposal on normal and exception exit paths.
- Added ``Sodium.memzero`` with empty-slice no-op and read-only slice rejection semantics.
- Added ``make pages`` Sphinx ``dirhtml`` and Crystal API portal assembly with ``html_copy_source = False`` and Phase 3 specs, ``ADR-003``, roadmap, and D2 diagrams, fulfilling ``[FUNC-008]`` and ``[TECH-008]``.

.. rubric:: Changed

- Pinned ``.gitlab-ci.yml`` to ``crystallang/crystal:1.22.3-alpine`` and deployed rendered HTML via ``make pages``.
- Standardized ``GNUmakefile`` to GNU Coding Standards with build-only default ``make``, separated ``check``/``lint``/``doc-check`` targets, and POSIX ``/bin/sh`` in ``docs/GNUmakefile``.
- Updated ``shard.yml`` development dependencies to ``ameba ~> 1.7.0`` and ``flaw ~> 0.1.0``.

.. rubric:: Fixed

- Fixed ``bin/flaw`` build entrypoint in ``GNUmakefile`` to ``lib/flaw/src/main.cr`` and restored ``crystal docs`` namespace emission in ``src/crystal-ecc-constant.cr``.

[0.2.2] - 2026-10-18
====================

.. rubric:: Added

- Implemented ``Ed25519PhStream`` (``[FUNC-006]``, ``[TECH-005]``, ``[TECH-006]``) for multi-part pre-hashed ``Ed25519ph`` (RFC 8032 Section 5.1) streaming signatures and verification in 208-byte ``sodium_malloc`` guarded memory with ``sodium_mprotect_readonly`` page locks and ``Sync::Mutex`` FFI synchronization.
- Implemented ``Kdf.derive_subkey`` and ``SecureBuffer`` (``[FUNC-007]``, ``[TECH-005]``, ``[TECH-007]``) for BLAKE2b-based deterministic guarded subkey derivation (16..64 bytes) from a 32-byte master key via ``crypto_kdf_derive_from_key``.
- Added ``Ed25519KeyPair.verify_detached`` and ``X25519KeyPair#shared_secret`` API entry points.
- Added RFC 8032 (``Ed25519`` and ``Ed25519ph``), RFC 7748 (``X25519`` iterative scalar multiplication), and Project Wycheproof edge-case test vectors verifying canonical ``S < L`` enforcement and all 8 low-order Curve25519 points.
- Phase 2 (``v0.2.2``) specifications defining ``[FUNC-006]`` and ``[FUNC-007]`` with 1:1 technical traceability (``[TECH-001]``..``[TECH-007]``) and ``ADR-002``.
- Dependency-tracked phased roadmaps (``TASK-101``..``TASK-105`` and ``TASK-201``..``TASK-204``) with explicit ``Fulfills``, ``Blocked By``, ``Unblocks``, and ``Critical Path`` chains.
- Declarative D2 architecture and roadmap diagrams (``docs/diagrams/architecture.d2``, ``docs/diagrams/roadmaps/roadmap.d2``, ``docs/diagrams/roadmaps/phase-1-mvp.d2``, and ``docs/diagrams/roadmaps/phase-2-enhancement.d2``) compiled to SVG.
- Visual brand assets ``assets/banner.svg`` and ``assets/icon.svg`` and full ``../init/lib`` alignment for ``README.md`` and ``CONTRIBUTING.rst``.

[0.2.1] - 2026-10-18
====================

.. rubric:: Added

- Full Sphinx and Crystal API documentation portal under ``docs/`` with modular business, functional, and technical specifications, Architecture Decision Records, phased roadmaps, audit logs, and user guides.
- Added ``LICENSE-DOCS`` (GNU Free Documentation License v1.3), root ``CODE_OF_HONOR.rst``, and ``.crstlint.yaml``.
- Added ``doc-check`` target in ``GNUmakefile`` enforcing ``crstlint`` and ``rstcheck`` validation alongside ``docs`` Sphinx ``dirhtml`` and Crystal API doc generation.

.. rubric:: Changed

- Aligned project metadata, ``.editorconfig``, ``.gitignore``, ``.ameba.yml``, ``CONTRIBUTING.rst``, and ``README.md`` with the standard Crystal library blueprint.

[0.2.0] - 2026-10-18
====================

.. rubric:: Security

- Enforced runtime ``libsodium`` major library version check (``>= 10``) in ``Sodium.init``.
- Eliminated TOCTOU Use-After-Free race conditions between ``Ed25519KeyPair#sign``, ``X25519KeyPair#diffie_hellman``, ``SharedSecret#consume``, and ``dispose`` by synchronizing the entire FFI execution and consumption span under ``Sync::Mutex``.
- Enforced hardware page protection via ``sodium_mprotect_readonly`` and ``sodium_mprotect_readwrite`` across ``PrivateKeyPointer`` and ``SharedSecret`` lifecycles.
- Prevented in-place mutation of ``PublicKey`` and ``Signature`` byte slices by returning defensive copies from ``#bytes`` while retaining internal ``protected def raw_bytes`` zero-copy reads.
- Validated ``PrivateKeyPointer`` buffer sizes in ``Ed25519KeyPair#initialize`` (64 bytes) and ``X25519KeyPair#initialize`` (32 bytes).

.. rubric:: Added

- Bound ``sodium_library_version_major`` and ``sodium_library_version_minor`` in ``LibSodium``.
- Added ``PublicKey#verify_ed25519`` and ``Ed25519KeyPair#verify`` convenience verification methods.
- Added ``PrivateKeyPointer.allocate``, ``PrivateKeyPointer#with_pointer``, and ``SharedSecret#with_unsafe_ptr`` for synchronized secure memory management.

.. rubric:: Changed

- Updated minimum Crystal version requirement to ``>= 1.21.0``.
- Overhauled ``GNUmakefile``, ``.ameba.yml``, ``.gitlab-ci.yml``, and reStructuredText technical documentation to pass strict static analysis and linting gates.

[0.1.2] - 2026-09-19
====================

.. rubric:: Security

- Eliminated critical Use-After-Free in ``SharedSecret#consume`` by implementing block-scoped invocation ``consume(& : Bytes -> T)`` with deterministic zeroization via ``ensure``.
- Hardened ``SharedSecret#consume`` with copy-on-consume semantics and immediate ``sodium_memzero`` wiping on the source allocation.
- Hardened ``LibSodium.sodium_init`` initialization and pointer deallocation with ``Sync::Mutex`` and ``Atomic(Bool)`` for Crystal 1.21 multithreaded Execution Context safety.
- Guarded ``Sodium.constant_time_equal?`` against null pointer FFI calls when comparing empty byte slices.

.. rubric:: Added

- Bound ``crypto_sign_seed_keypair`` and ``crypto_box_seed_keypair`` from LibSodium.
- Added deterministic key derivation from 32-byte seeds (``.from_seed``) for both ``Ed25519KeyPair`` and ``X25519KeyPair``.
- Bound ``sodium_mprotect_noaccess``, ``sodium_mprotect_readonly``, and ``sodium_mprotect_readwrite`` for page-level memory protection.

.. rubric:: Refactored

- Decomposed monolithic 222-line source file into clean submodules under 120 lines (``lib_sodium.cr``, ``types.cr``, ``sodium.cr``, ``secure_memory.cr``, ``ed25519.cr``, and ``x25519.cr``).

[0.1.1] - 2026-08-13
====================

.. rubric:: Fixed

- Removed leaking macro ``uninitialized(type)`` in favor of Crystal's native type system.
- Replaced verbose block syntax with concise block shorthand.

.. rubric:: Refactored

- Modernized spec type hierarchy checks using native Crystal inheritance operators (``< Reference``, ``< Struct``).

[0.1.0] - 2026-06-05
====================

.. rubric:: Added

- Initial orchestrated release of the architecture.
- Full TDD specifications with >80% code coverage.
- Code of Honor integration.
- FHS 3 compliant GNUmakefile.
- GitLab CI/CD Alpine pipeline.
