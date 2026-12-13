==================
Phase 3: Hardening
==================

Timeline and Objectives
-----------------------

* **Target Release**: ``v0.2.3``
* **Status**: Planned
* **Objective**: Pin continuous integration to ``crystallang/crystal:1.22.3-alpine`` on Alpine Linux, assemble compiled Sphinx ``dirhtml`` and Crystal API documentation into ``public/`` via ``make pages`` with zero ``.rst`` or ``conf.py`` leakage and strict ``sphinx-build -W`` enforcement, and deliver zero-GC-staging guarded buffer cloning, ECDH ``SharedSecret`` to ``SecureBuffer`` transfer, and in-place caller slice zeroization via ``Sodium.memzero``.

Phase 3 Dependency Graph
------------------------

.. image:: ../../diagrams/roadmaps/phase-3-hardening.svg
   :alt: Phase 3 Hardening Dependency Graph
   :align: center

Milestone 3.1: Reproducible CI and Compiled Documentation Portal
----------------------------------------------------------------

* **TASK-301: Alpine 1.22.3 CI Pinning and Compiled Sphinx Pages Assembly**

  - **Status**: Planned, ``[ ]``
  - **Fulfills**: ``[FUNC-008]``, ``[TECH-008]``
  - **Blocked By**: ``TASK-204`` from Phase 2 Completion
  - **Unblocks**: ``v0.2.3`` Release Gate
  - **Deliverable**: Updated ``.gitlab-ci.yml``, root ``GNUmakefile`` ``pages`` target, and ``docs/GNUmakefile`` ``-W`` strict Sphinx ``dirhtml`` builder verified with zero source leakage under ``public/``.
  - **Scope**: Pin ``.gitlab-ci.yml`` ``default: image:`` to ``crystallang/crystal:1.22.3-alpine``, strictly enforcing Alpine Linux with zero Debian or Ubuntu images. Add ``-W`` to ``sphinx-build`` in ``docs/GNUmakefile`` ``dirhtml``, add ``.PHONY`` target ``pages`` in the root ``GNUmakefile`` compiling Sphinx ``dirhtml`` into ``public/`` and Crystal API documentation into ``public/technical/api/`` while asserting ``public/index.html`` and ``public/technical/api/index.html`` exist with zero ``.rst`` or ``conf.py`` files under ``public/``, and update the ``.gitlab-ci.yml`` ``pages`` job to install ``make libsodium-dev py3-sphinx py3-sphinx_rtd_theme`` and run ``make pages``.

Milestone 3.2: Zero-GC-Staging Guarded Memory Cloning and Transfer
------------------------------------------------------------------

* **TASK-302: Guarded Memory Cloning, SharedSecret Transfer, and Caller Slice Zeroization**

  - **Status**: Planned, ``[ ]``
  - **Fulfills**: ``[FUNC-009]``, ``[TECH-005]``, ``[TECH-009]``
  - **Blocked By**: ``TASK-204`` from Phase 2 Completion
  - **Unblocks**: ``v0.2.3`` Release Gate
  - **Deliverable**: ``PrivateKeyPointer#clone_guarded``, ``SharedSecret#to_secure_buffer``, ``SharedSecret#consume_guarded``, and ``Sodium.memzero`` in ``src/crystal-ecc-constant/secure_memory.cr`` and ``src/crystal-ecc-constant/sodium.cr`` with full Red-Green-Refactor unit and multi-fiber concurrency specs.
  - **Scope**: Implement ``PrivateKeyPointer#clone_guarded : PrivateKeyPointer``, also exposed via ``SecureBuffer``, copying ``@size`` bytes directly from ``@pointer`` into ``PrivateKeyPointer.allocate(@size)`` under ``@mutex`` without intermediate GC ``Bytes`` slices and raising ``SodiumError`` if disposed. Implement ``SharedSecret#to_secure_buffer : SecureBuffer`` and ``SharedSecret#consume_guarded(& : SecureBuffer -> T) : T forall T`` copying the 32-byte shared secret directly from guarded ``@ptr`` into a fresh ``SecureBuffer`` under ``@mutex`` and deterministically wiping and disposing ``self`` inside ``ensure`` without intermediate GC ``Bytes`` allocations, with ``#consume_guarded`` also deterministically disposing the yielded ``SecureBuffer`` inside an outer ``ensure`` block and both raising ``SodiumError`` if already consumed or disposed. Implement ``Crystal::Ecc::Constant::Sodium.memzero(slice : Bytes) : Nil`` wiping mutable caller-owned slices in place via ``LibSodium.sodium_memzero``, returning as a no-op when ``slice.empty?`` is ``true`` and raising ``ArgumentError`` when a non-empty slice is marked ``read_only?``.

Critical Path
-------------

``TASK-301`` and ``TASK-302`` are both unblocked by Phase 2 ``TASK-204`` and execute independently before converging on the ``v0.2.3`` Release Gate. ``TASK-302`` defines the critical path because it modifies ``libsodium`` guarded memory FFI synchronization and requires full Red-Green-Refactor unit, disposal, and ``Fiber::ExecutionContext::Parallel`` concurrency verification:

``TASK-204 -> TASK-302 -> v0.2.3 Release Gate``

Both Phase 3 tasks remain in ``Planned`` status awaiting Stage B Red TDD spec authoring and implementation.
