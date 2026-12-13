===============
Project Roadmap
===============

Overview
--------

This document defines the macro-level timeline, phase gating, and bidirectional requirement traceability for ``crystal-ecc-constant``. Every milestone and atomic task maps directly to functional requirements ``[FUNC-001]`` through ``[FUNC-009]`` and technical specifications ``[TECH-001]`` through ``[TECH-009]``.

Macro-Timeline Diagram
----------------------

.. image:: ../diagrams/roadmaps/roadmap.svg
   :alt: Crystal ECC Constant Macro Roadmap
   :align: center

Phase Summary
-------------

.. list-table::
   :widths: 25 15 15 22 23
   :header-rows: 1

   * - Phase
     - Target Version
     - Status
     - Functional Scope
     - Technical Scope
   * - :doc:`Phase 1: MVP <roadmaps/phase-1-mvp>`
     - ``v0.2.1``
     - Completed
     - ``[FUNC-001]``..``[FUNC-005]``
     - ``[TECH-001]``..``[TECH-005]``
   * - :doc:`Phase 2: Enhancement <roadmaps/phase-2-enhancement>`
     - ``v0.2.2``
     - Completed
     - ``[FUNC-006]``..``[FUNC-007]``
     - ``[TECH-005]``..``[TECH-007]``
   * - :doc:`Phase 3: Hardening <roadmaps/phase-3-hardening>`
     - ``v0.2.3``
     - Completed
     - ``[FUNC-008]``..``[FUNC-009]``
     - ``[TECH-005]``, ``[TECH-008]``..``[TECH-009]``

* :doc:`Phase 1: MVP <roadmaps/phase-1-mvp>`, ``v0.2.1``, Completed: Delivered guarded memory secret isolation via ``SecureBuffer`` and ``PrivateKeyPointer``, constant-time Ed25519 digital signatures, constant-time X25519 ECDH key agreement with single-use ``SharedSecret#consume`` auto-disposal, ``sodium_memcmp`` constant-time equality, ``Sync::Mutex`` FFI concurrency safety across ``Fiber::ExecutionContext::Parallel``, and the Sphinx and Crystal API documentation suite.
* :doc:`Phase 2: Enhancement <roadmaps/phase-2-enhancement>`, ``v0.2.2``, Completed: Delivered RFC 8032 Section 5.1 pre-hashed ``Ed25519ph`` streaming signatures in guarded memory via ``Ed25519PhStream`` and ``crypto_sign_ed25519ph_state``, BLAKE2b guarded subkey derivation via ``Kdf.derive_subkey`` and ``crypto_kdf_derive_from_key``, and automated RFC 8032, RFC 7748, and Project Wycheproof edge-case vector verification.
* :doc:`Phase 3: Hardening <roadmaps/phase-3-hardening>`, ``v0.2.3``, Completed: Delivered GitLab CI pinning to ``crystallang/crystal:1.22.3-alpine``, strict ``sphinx-build -W`` and ``make pages`` compiled documentation assembly into ``public/`` with zero ``.rst`` or ``conf.py`` leakage, and zero-GC-staging ``PrivateKeyPointer#clone_guarded``, ``SharedSecret#to_secure_buffer``, ``SharedSecret#consume_guarded``, and ``Sodium.memzero``.

.. toctree::
   :maxdepth: 1
   :caption: Roadmap Phases

   roadmaps/phase-1-mvp
   roadmaps/phase-2-enhancement
   roadmaps/phase-3-hardening
   audits/index
