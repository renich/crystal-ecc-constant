====================
Phase 2: Enhancement
====================

Timeline and Objectives
-----------------------

* **Target Release**: ``v0.2.2``
* **Status**: Completed
* **Objective**: Deliver RFC 8032 Section 5.1 pre-hashed ``Ed25519ph`` streaming signatures in guarded memory, BLAKE2b guarded subkey derivation via ``crypto_kdf_derive_from_key``, and automated RFC 8032, RFC 7748, and Project Wycheproof edge-case vector verification.

Phase 2 Dependency Graph
------------------------

.. image:: ../../diagrams/roadmaps/phase-2-enhancement.svg
   :alt: Phase 2 Enhancement Dependency Graph
   :align: center

Milestone 2.1: Ed25519ph Streaming Signatures
---------------------------------------------

* **TASK-201: LibSodium Ed25519ph and crypto_kdf C ABI Bindings**

  - **Status**: Completed, ``[x]``
  - **Fulfills**: ``[FUNC-006]``, ``[FUNC-007]``, ``[TECH-006]``, ``[TECH-007]``
  - **Blocked By**: ``TASK-105`` from Phase 1 Completion
  - **Unblocks**: ``TASK-202``, ``TASK-203``
  - **Scope**: Bind 208-byte ``CryptoSignEd25519phState``, ``crypto_sign_ed25519ph_init``, ``crypto_sign_ed25519ph_update``, ``crypto_sign_ed25519ph_final_create``, ``crypto_sign_ed25519ph_final_verify``, and ``crypto_kdf_derive_from_key`` inside ``LibSodium``.

* **TASK-202: Guarded Ed25519ph Streaming State Implementation**

  - **Status**: Completed, ``[x]``
  - **Fulfills**: ``[FUNC-006]``, ``[TECH-006]``
  - **Blocked By**: ``TASK-201``
  - **Unblocks**: ``TASK-204``
  - **Scope**: Implement ``Ed25519PhStream`` allocating the 208-byte ``CryptoSignEd25519phState`` inside ``sodium_malloc`` guarded memory, toggling ``sodium_mprotect_readwrite`` and ``sodium_mprotect_readonly`` under ``@mutex.synchronize`` during ``#update``, and acquiring ``@mutex.synchronize`` in ``#final_sign`` and ``#final_verify`` to unlock the state page via ``sodium_mprotect_readwrite`` prior to invoking ``crypto_sign_ed25519ph_final_create`` or ``crypto_sign_ed25519ph_final_verify``, because ``libsodium`` finalizes ``state->hs`` in place, before deterministically zeroing via ``sodium_memzero`` and freeing via ``sodium_free`` the state buffer inside an ``ensure`` block.

Milestone 2.2: Guarded Subkey KDF and Wycheproof Vectors
--------------------------------------------------------

* **TASK-203: Guarded crypto_kdf Subkey Derivation**

  - **Status**: Completed, ``[x]``
  - **Fulfills**: ``[FUNC-007]``, ``[TECH-007]``
  - **Blocked By**: ``TASK-201``
  - **Unblocks**: ``TASK-204``
  - **Scope**: Implement ``Kdf.derive_subkey`` accepting a 32-byte guarded master key, 64-bit ``subkey_id``, and 8-byte ``context`` string, outputting 16-to-64-byte subkeys directly into read-only ``SecureBuffer`` guarded memory without touching the Crystal GC heap. A ``master_key.size`` unequal to 32, a ``context.bytesize`` unequal to 8, or a ``subkey_size`` outside 16 through 64 bytes raises ``ArgumentError``, while a disposed ``master_key`` or non-zero ``crypto_kdf_derive_from_key`` return code raises ``SodiumError``.

* **TASK-204: RFC 8032, RFC 7748, and Project Wycheproof Edge-Case Vector Suite**

  - **Status**: Completed, ``[x]``
  - **Fulfills**: ``[FUNC-006]``, ``[FUNC-007]``, ``[TECH-005]``, ``[TECH-006]``, ``[TECH-007]``
  - **Blocked By**: ``TASK-202``, ``TASK-203``
  - **Unblocks**: ``v0.2.2`` Release Gate, ``TASK-301``, ``TASK-302``
  - **Scope**: Integrate automated test vector runners for RFC 8032 covering ``Ed25519`` and ``Ed25519ph``, RFC 7748 covering ``X25519``, and Project Wycheproof edge-case vectors verifying rejection of small-order Curve25519 points, non-canonical Edwards points, and malleable ``S >= L`` signature scalars.

Critical Path
-------------

``TASK-202`` and ``TASK-203`` both depend on ``TASK-201`` and execute in parallel before converging at ``TASK-204``:

``TASK-201 -> TASK-202 -> TASK-204`` and ``TASK-201 -> TASK-203 -> TASK-204``

All four tasks are complete and verified under ``v0.2.2`` with zero dependency violations.
