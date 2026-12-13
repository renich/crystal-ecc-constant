=====================
Architecture Overview
=====================

Requirement Mapping
-------------------

Fulfills ``[FUNC-001]``, ``[FUNC-002]``, ``[FUNC-003]``, ``[FUNC-004]``, ``[FUNC-005]``, ``[FUNC-006]``, ``[FUNC-007]``, and ``[FUNC-009]``; see :doc:`../../functional/specs/core-requirements`.

Architectural Diagram
---------------------

.. image:: ../../diagrams/architecture.svg
   :alt: Crystal::Ecc::Constant Architecture
   :align: center

Introduction and Purpose
------------------------

``crystal-ecc-constant`` provides a constant-time Crystal wrapper for elliptic curve cryptography via ``libsodium``. Its primary purpose is to deliver Ed25519 digital signatures, pre-hashed ``Ed25519ph`` streaming signatures, X25519 Diffie-Hellman key agreement, guarded subkey derivation, and zero-GC-staging secret transfers while enforcing strict memory safety guarantees. Because Crystal's garbage collector scans managed heap memory, this shard isolates all sensitive cryptographic scalars and streaming states inside ``libsodium``'s guarded memory arena so the GC never scans, moves, or retains copies of private keys, shared secrets, or derived subkeys.

Library Layout and Namespaces
-----------------------------

The library source is organized under the ``Crystal::Ecc::Constant`` namespace:

* **``src/crystal-ecc-constant.cr``**: Shard entrypoint and semantic ``VERSION`` constant definition.
* **``src/crystal-ecc-constant/lib_sodium.cr``**: Low-level C ABI bindings in ``LibSodium`` for initialization, Ed25519, ``Ed25519ph``, X25519, ``crypto_kdf``, constant-time comparison, ``sodium_memzero``, and ``sodium_malloc`` page protection.
* **``src/crystal-ecc-constant/types.cr``**: ``SodiumError`` exception class and immutable 32-byte ``PublicKey`` and 64-byte ``Signature`` value structs with defensive copy accessors.
* **``src/crystal-ecc-constant/sodium.cr``**: ``Sodium`` struct providing thread-safe atomic initialization, runtime ``libsodium`` major version validation requiring version 10 or newer, ``constant_time_equal?``, and caller slice zeroization via ``Sodium.memzero``.
* **``src/crystal-ecc-constant/secure_memory.cr``**: ``SecureBuffer`` and ``PrivateKeyPointer`` alongside ``SharedSecret`` reference classes managing ``sodium_malloc`` allocations, ``sodium_mprotect_readonly`` hardware page locks, ``Sync::Mutex`` concurrency guards, zero-GC-staging ``#clone_guarded``, ``#consume_guarded``, and ``#to_secure_buffer`` transfers, and deterministic ``sodium_memzero`` disposal.
* **``src/crystal-ecc-constant/ed25519.cr``**: ``Ed25519KeyPair`` class supporting random generation, 32-byte seed derivation, detached signing, and constant-time verification.
* **``src/crystal-ecc-constant/ed25519ph.cr``**: ``Ed25519PhStream`` class implementing RFC 8032 Section 5.1 multi-part pre-hashed streaming signatures and verification with a 208-byte ``crypto_sign_ed25519ph_state`` in ``sodium_malloc`` guarded memory.
* **``src/crystal-ecc-constant/x25519.cr``**: ``X25519KeyPair`` class supporting random generation, 32-byte seed derivation, and ECDH shared secret computation.
* **``src/crystal-ecc-constant/kdf.cr``**: ``Kdf`` module providing BLAKE2b-based deterministic guarded subkey derivation via ``Kdf.derive_subkey`` backed by ``crypto_kdf_derive_from_key``.

Technical Specifications
------------------------

* **[TECH-001] Guarded Memory Lifecycle for SecureBuffer and PrivateKeyPointer**; fulfills ``[FUNC-001]``, ``[FUNC-005]``:
  All private keys, subkeys, and secret buffers are confined to ``libsodium``'s guarded memory arena via ``SecureBuffer`` and ``PrivateKeyPointer``. Allocation executes ``LibSodium.sodium_malloc``, which pins pages in physical memory with ``mlock`` and places canary and guard pages around the region. Immediately after population inside the initialization block, ``LibSodium.sodium_mprotect_readonly`` marks the memory pages read-only. If initialization raises an exception, the allocator immediately restores read-write permissions, zeroes the region via ``sodium_memzero``, and frees it via ``sodium_free``. All FFI access spans via ``#with_pointer`` and disposal operations via ``#dispose`` execute under ``Sync::Mutex`` to prevent time-of-check to time-of-use Use-After-Free race conditions across ``Fiber::ExecutionContext::Parallel`` threads. Wrapper types use heap-allocated ``class`` reference semantics rather than stack-allocated ``struct`` value semantics to prevent raw pointer duplication and double-free vulnerabilities.

* **[TECH-002] Constant-Time Ed25519KeyPair and X25519KeyPair Operations**; fulfills ``[FUNC-002]``, ``[FUNC-003]``:
  ``Ed25519KeyPair`` manages a 32-byte ``PublicKey`` and a 64-byte guarded secret key, providing ``.generate`` via ``crypto_sign_keypair``, ``.from_seed`` via ``crypto_sign_seed_keypair``, ``#sign`` via ``crypto_sign_detached``, ``#verify``, ``.verify_detached``, and ``PublicKey#verify_ed25519`` via ``crypto_sign_verify_detached``. ``X25519KeyPair`` manages a 32-byte ``PublicKey`` and a 32-byte guarded scalar, providing ``.generate`` via ``crypto_box_keypair``, ``.from_seed`` via ``crypto_box_seed_keypair``, and ``#diffie_hellman`` plus ``#shared_secret`` via ``crypto_scalarmult``. If ``crypto_scalarmult`` returns non-zero due to a small-order or all-zero peer public key, the allocated ``SharedSecret`` is immediately disposed before raising ``SodiumError``.

* **[TECH-003] Single-Use SharedSecret Consumption and Auto-Disposal**; fulfills ``[FUNC-003]``:
  ``SharedSecret`` wraps a 32-byte ECDH output buffer in ``sodium_malloc`` guarded memory locked read-only via ``sodium_mprotect_readonly``. ``SharedSecret#consume(& : Bytes -> T)`` synchronizes under ``Sync::Mutex``, verifies that the secret has neither been consumed nor disposed, yields a read-only ``Bytes`` view to the caller's block, and deterministically unlocks, zeroes via ``sodium_memzero``, and frees via ``sodium_free`` the underlying guarded buffer inside an ``ensure`` block. The blockless overload ``SharedSecret#consume : Bytes`` copies the 32-byte secret into a fresh buffer and immediately wipes and frees the guarded arena allocation before returning.

* **[TECH-006] Ed25519ph Guarded Streaming State for v0.2.2**; fulfills ``[FUNC-006]``:
  For Phase 2, target release ``v0.2.2``, ``Ed25519PhStream`` allocates the 208-byte ``LibSodium::CryptoSignEd25519phState`` SHA-512 internal state inside ``sodium_malloc`` guarded memory rather than on the Crystal GC heap. ``#initialize`` invokes ``crypto_sign_ed25519ph_init`` and locks the state read-only via ``sodium_mprotect_readonly``. Each call to ``#update(chunk : Bytes)`` synchronizes under ``@mutex.synchronize``, unlocks the state page via ``sodium_mprotect_readwrite``, invokes ``crypto_sign_ed25519ph_update``, and re-locks the page via ``sodium_mprotect_readonly``. Both ``#final_sign(keypair : Ed25519KeyPair)`` and ``#final_verify(public_key : PublicKey, signature : Signature)`` acquire ``@mutex.synchronize`` and unlock the guarded 208-byte ``CryptoSignEd25519phState`` page via ``sodium_mprotect_readwrite`` prior to invoking ``crypto_sign_ed25519ph_final_create`` or ``crypto_sign_ed25519ph_final_verify``, because ``libsodium`` finalizes ``state->hs`` in place by writing padding and bit-length blocks into the state buffer, and deterministically zero via ``sodium_memzero`` and free via ``sodium_free`` the state buffer inside an ``ensure`` block.

* **[TECH-007] Guarded crypto_kdf Subkey Derivation and Wycheproof Test Harness for v0.2.2**; fulfills ``[FUNC-007]``:
  For Phase 2, target release ``v0.2.2``, ``Kdf.derive_subkey(master_key : SecureBuffer, subkey_id : UInt64, context : String, subkey_size : Int32 = 32) : SecureBuffer`` validates parameters before allocation: a ``master_key.size`` unequal to 32, a ``context.bytesize`` unequal to 8, or a ``subkey_size`` outside 16 through 64 bytes raises ``ArgumentError``. It then allocates the target ``SecureBuffer`` in ``sodium_malloc`` guarded memory, invokes ``LibSodium.crypto_kdf_derive_from_key`` while holding ``master_key``'s mutex lock, and marks the derived subkey read-only via ``sodium_mprotect_readonly`` before returning; a disposed ``master_key`` or a non-zero ``crypto_kdf_derive_from_key`` return code immediately disposes any target buffer and raises ``SodiumError``. The automated verification harness executes embedded official RFC 8032, RFC 7748, and Project Wycheproof test vectors to verify rejection of low-order X25519 points, non-canonical Ed25519 points, and malleable ``S >= L`` scalars.

* **[TECH-009] Zero-GC-Staging Guarded Buffer Cloning, Transfer, and Slice Zeroization for v0.2.3**; fulfills ``[FUNC-009]``:
  For Phase 3, target release ``v0.2.3``, secret duplication and ECDH-to-KDF material handoff bypass the Crystal garbage-collected heap entirely:

  * ``PrivateKeyPointer#clone_guarded : PrivateKeyPointer``, also exposed through ``alias SecureBuffer = PrivateKeyPointer``, acquires ``@mutex.synchronize``, raises ``SodiumError`` if ``@disposed || @pointer.null?``, and invokes ``PrivateKeyPointer.allocate(@size)`` to copy ``@size`` bytes directly from ``@pointer`` into the newly allocated guarded pointer via ``@pointer.copy_to(dest, @size)`` before ``sodium_mprotect_readonly`` locks the destination region, allocating zero intermediate GC-managed ``Bytes`` buffers.
  * ``SharedSecret#to_secure_buffer : SecureBuffer`` acquires ``@mutex.synchronize``, raises ``SodiumError`` if ``@consumed`` or ``@disposed || @ptr.null?``, marks ``@consumed = true``, and executes ``SecureBuffer.allocate(@size) { |dest| @ptr.copy_to(dest, @size) }`` inside a ``begin ... ensure dispose_unlocked end`` block so the 32-byte ECDH shared secret transfers directly between guarded pages while ``self`` is deterministically unlocked, zeroized, and freed without intermediate GC-heap copies.
  * ``SharedSecret#consume_guarded(& : SecureBuffer -> T) : T forall T`` transfers ``self`` into a fresh read-only ``SecureBuffer`` via ``#to_secure_buffer``, which wipes and disposes ``self`` under ``@mutex`` inside ``ensure``, yields the temporary ``SecureBuffer`` to the caller block, and invokes ``buffer.dispose`` inside an outer ``ensure`` block so both guarded allocations are deterministically wiped and freed even when the caller block raises an exception.
  * ``Crystal::Ecc::Constant::Sodium.memzero(slice : Bytes) : Nil`` returns ``nil`` immediately as a no-op when ``slice.empty?`` is ``true``, raises ``ArgumentError`` when ``slice.read_only?`` is ``true`` on a non-empty slice to prevent memory protection faults on immutable pages, and otherwise runs ``Sodium.ensure_initialized`` followed by ``LibSodium.sodium_memzero(slice.to_unsafe.as(Void*), slice.size.to_u64)`` to wipe caller-owned slices in place.
