==========================================================================
ADR-003: Phase 3 Alpine 1.22.3 CI Pinning and Zero-GC Guarded Memory Flows
==========================================================================

:Status: Accepted
:Date: 2026-12-13
:Deciders: Core Shard Architecture Team

Context
-------

Two hardening gaps remained after the Phase 2 ``v0.2.2`` release:

#. **Floating CI Images and Uncompiled Pages Deployment**: ``.gitlab-ci.yml`` referenced the floating ``crystallang/crystal:latest-alpine`` tag, risking non-reproducible compiler upgrades across pipelines, while the ``pages`` job copied raw ``docs/*`` files into ``public/`` without running Sphinx ``dirhtml`` compilation. That left ``public/index.html`` absent and leaked raw ``.rst`` sources and ``docs/conf.py`` directly into the published artifact directory.
#. **Transient GC-Heap Staging During Secret Duplication and ECDH-to-KDF Handoff**: Duplicating an existing ``PrivateKeyPointer`` or ``SecureBuffer`` previously required exporting via ``#to_bytes`` and re-importing via ``.from_bytes``, materializing an unpinned ``Bytes`` copy on the Crystal garbage-collected heap. Similarly, feeding a 32-byte X25519 ``SharedSecret`` into ``Kdf.derive_subkey`` lacked a direct guarded-to-guarded ``SecureBuffer`` handoff, and callers holding mutable external seed or secret slices lacked a dead-store-resistant ``sodium_memzero`` helper on ``Sodium``.

Decision
--------

#. **Pinned Alpine 1.22.3 CI and Strict Pages Portal Target**: Fulfill ``[FUNC-008]`` and ``[TECH-008]`` for Phase 3, target release ``v0.2.3``, by pinning ``.gitlab-ci.yml`` ``default: image:`` to ``crystallang/crystal:1.22.3-alpine``, strictly using Alpine Linux with zero Debian or Ubuntu images. Enforce ``-W`` on ``sphinx-build`` inside ``docs/GNUmakefile`` ``dirhtml``, add a root ``GNUmakefile`` ``.PHONY`` ``pages`` target that compiles Sphinx ``dirhtml`` into ``public/`` and ``crystal docs`` into ``public/technical/api/`` while asserting ``public/index.html`` and ``public/technical/api/index.html`` exist with zero ``.rst`` or ``conf.py`` leakage under ``public/``, and update the ``.gitlab-ci.yml`` ``pages`` job to install ``make libsodium-dev py3-sphinx py3-sphinx_rtd_theme`` and run ``make pages``.
#. **Zero-GC-Staging Guarded Cloning and SharedSecret Transfer**: Fulfill ``[FUNC-009]``, ``[TECH-009]``, and ``[TECH-005]`` by implementing ``PrivateKeyPointer#clone_guarded : PrivateKeyPointer`` on ``PrivateKeyPointer`` and its ``SecureBuffer`` alias to copy ``@size`` bytes directly from ``@pointer`` into a fresh ``PrivateKeyPointer.allocate(@size)`` region under ``@mutex``, raising ``SodiumError`` when disposed. Implement ``SharedSecret#to_secure_buffer : SecureBuffer`` and ``SharedSecret#consume_guarded(& : SecureBuffer -> T) : T forall T`` to copy the 32-byte ECDH shared secret directly from guarded ``@ptr`` into a fresh read-only ``SecureBuffer`` under ``@mutex`` while deterministically wiping and disposing ``self`` inside ``ensure`` without intermediate GC-heap ``Bytes`` copies, with ``#consume_guarded`` also deterministically disposing the yielded ``SecureBuffer`` inside an outer ``ensure`` block and both methods raising ``SodiumError`` when already consumed or disposed.
#. **In-Place Caller Slice Zeroization**: Expose ``Crystal::Ecc::Constant::Sodium.memzero(slice : Bytes) : Nil`` backed by ``LibSodium.sodium_memzero`` to wipe caller-owned mutable slices in place, returning immediately as a no-op when ``slice.empty?`` is ``true`` and raising ``ArgumentError`` when a non-empty slice is marked ``read_only?``.

Consequences
------------

* **Positive**: GitLab CI pipelines execute reproducibly against Crystal 1.22.3 on Alpine Linux; GitLab Pages serves compiled Sphinx HTML and Crystal API documentation verified free of source leakage; secret cloning and ECDH-to-KDF pipelines maintain 100% ``sodium_malloc`` isolation with zero transient GC heap copies; callers gain deterministic ``sodium_memzero`` wiping for external mutable buffers.
* **Negative**: ``make pages`` requires ``sphinx-build`` and ``sphinx_rtd_theme`` in the documentation build environment, and callers invoking ``SharedSecret#to_secure_buffer`` assume responsibility for calling ``#dispose`` on the returned ``SecureBuffer``.
