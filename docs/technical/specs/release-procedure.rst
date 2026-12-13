=========================================
Release Procedure and Versioning Playbook
=========================================

Overview
--------

This document defines the deterministic, repeatable release and continuous integration workflow for ``crystal-ecc-constant``. It enforces Semantic Versioning 2.0.0, Keep a Changelog 1.1.0 compliance, pinned Alpine Linux CI reproducibility, strict Sphinx and Crystal API portal compilation, multi-file version alignment, local pre-push linting, signed GPG Git tags, and automated GitLab Pages publication.

Requirement Mapping
-------------------

Fulfills ``[FUNC-005]`` and ``[FUNC-008]``.

Technical Specification
-----------------------

* **[TECH-008] Reproducible Crystal 1.22.3 Alpine CI and Strict Sphinx Pages Assembly**; fulfills ``[FUNC-008]``:
  For Phase 3, target release ``v0.2.3``, continuous integration and documentation publication enforce deterministic container pinning and compiled artifact isolation:

  * ``.gitlab-ci.yml`` pins ``default: image:`` to ``crystallang/crystal:1.22.3-alpine``, running exclusively on Alpine Linux via ``apk add --no-cache`` with zero Debian or Ubuntu images.
  * ``docs/GNUmakefile`` invokes ``$(SPHINXBUILD) -W -b dirhtml "$(SOURCEDIR)" "$(BUILDDIR)"`` inside the ``dirhtml`` target so any Sphinx warning terminates the build with a non-zero exit status.
  * The root ``GNUmakefile`` declares ``pages`` in ``.PHONY``. Running ``make pages`` removes any stale ``public/`` directory, compiles Sphinx ``dirhtml`` output via ``$(MAKE) -C docs dirhtml``, copies the rendered HTML tree from ``docs/build/dirhtml/`` into ``public/``, compiles Crystal API reference documentation directly into ``public/technical/api`` via ``$(CRYSTAL) docs -o public/technical/api``, asserts that ``public/index.html`` and ``public/technical/api/index.html`` both exist, and verifies that zero ``.rst`` or ``conf.py`` source files exist anywhere under ``public/``.
  * The ``.gitlab-ci.yml`` ``pages`` job installs ``make libsodium-dev py3-sphinx py3-sphinx_rtd_theme`` via ``apk add --no-cache`` in ``before_script`` and runs ``make pages`` in ``script`` before archiving ``public/`` for GitLab Pages deployment.

Multi-File Version Alignment Checklist
--------------------------------------

Prior to tagging any release, the version string must be updated across the codebase:

#. **``shard.yml``**:

   .. code-block:: yaml

      version: 0.2.3

#. **``src/crystal-ecc-constant.cr``**:

   .. code-block:: crystal

      VERSION = "0.2.3"

#. **``docs/conf.py``**:

   .. code-block:: python

      release = '0.2.3'

#. **``CHANGELOG.rst``**:
   Promote items from ``[Unreleased]`` under a new version header using ``.. rubric::`` sections:

   .. code-block:: rst

      [0.2.3] - 2026-12-13
      ====================

      .. rubric:: Added

      - Implemented ``PrivateKeyPointer#clone_guarded``, ``SharedSecret#consume_guarded``, ``SharedSecret#to_secure_buffer``, and ``Sodium.memzero``.

Step-by-Step Release Execution Playbook
---------------------------------------

Step 1: Local Quality Assurance and Spec Verification
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Execute the build check, static analyzers, spec test suite, documentation lint gates, and compiled Pages portal assembly locally:

.. code-block:: bash

   make
   make lint
   make check
   make doc-check
   make pages

All specs must pass with 0 failures, 0 errors, 0 Ameba lint issues, 0 Flaw security findings, 0 ``crstlint`` or ``rstcheck`` warnings, 0 Sphinx ``-W`` warnings, and verified ``public/index.html`` plus ``public/technical/api/index.html`` outputs with zero ``.rst`` or ``conf.py`` leakage under ``public/``.

Step 2: Commit Version Bump and Changelog Update
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Stage and commit version changes adhering to Conventional Commit standards:

.. code-block:: bash

   git add shard.yml src/crystal-ecc-constant.cr docs/conf.py CHANGELOG.rst
   git commit -m "chore(release): bump version to 0.2.3"

Step 3: Create Signed Annotated Git Tag
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Create a GPG-signed Git tag for the release:

.. code-block:: bash

   git tag -s v0.2.3 -m "Release v0.2.3"

Step 4: Push Branch and Tags to GitLab
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Push the release commit and tag to the remote GitLab repository:

.. code-block:: bash

   git push origin master --tags

Step 5: Automated GitLab CI Release Trigger
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Pushing to the default branch or a release tag triggers the GitLab CI pipeline in ``.gitlab-ci.yml`` on ``crystallang/crystal:1.22.3-alpine``, which executes ``make all lint check doc-check`` in the ``test`` stage and executes ``make pages`` in the ``pages`` stage to publish the compiled Sphinx and Crystal API documentation portal to GitLab Pages.
