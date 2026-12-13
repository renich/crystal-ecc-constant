require "./spec_helper"

private module Phase3SpecSupport
  PARALLEL_CTX : Fiber::ExecutionContext::Parallel = Fiber::ExecutionContext::Parallel.new("phase3-spec", 4)

  # Clones a guarded buffer, snapshots its pointer address and bytes, and disposes the clone.
  def self.clone_snapshot(source : Crystal::Ecc::Constant::SecureBuffer) : Tuple(UInt64, Bytes)
    cloned = source.clone_guarded
    {cloned.pointer.address, cloned.to_bytes}
  ensure
    cloned.try(&.dispose)
  end

  # Consumes a SharedSecret via consume_guarded or to_secure_buffer and returns its bytes.
  def self.transfer_once(secret : Crystal::Ecc::Constant::SharedSecret, use_block : Bool) : Bytes
    return secret.consume_guarded(&.to_bytes) if use_block
    transferred = secret.to_secure_buffer
    transferred.to_bytes
  ensure
    transferred.try(&.dispose)
  end

  # Executes synchronized parallel workers across PARALLEL_CTX and collects outcomes.
  def self.parallel_race(workers : Int32, &task : Int32 -> T) : Array(T | Exception) forall T
    ready = Channel(Nil).new(workers)
    gate = Channel(Nil).new
    outcomes = Channel(T | Exception).new(workers)
    workers.times do |worker_idx|
      PARALLEL_CTX.spawn do
        ready.send(nil)
        gate.receive?
        outcomes.send(task.call(worker_idx))
      rescue err : Exception
        outcomes.send(err)
      end
    end
    workers.times { ready.receive }
    gate.close
    Array(T | Exception).new(workers) { outcomes.receive }
  end
end

# Verifies [FUNC-009]
describe "Crystal::Ecc::Constant::PrivateKeyPointer#clone_guarded" do
  # Verifies [FUNC-009]
  it "duplicates buffers into distinct guarded pages with bidirectional disposal isolation" do
    raw_payload = Bytes.new(32) { |index| ((index * 7) ^ 0x5A).to_u8 }
    source_buf = Crystal::Ecc::Constant::PrivateKeyPointer.from_bytes(raw_payload)
    cloned_buf = source_buf.clone_guarded
    cloned_buf.should_not be(source_buf)
    cloned_buf.size.should eq(32)
    cloned_buf.pointer.address.should_not eq(0_u64)
    cloned_buf.pointer.address.should_not eq(source_buf.pointer.address)
    cloned_buf.to_bytes.should eq(raw_payload)
    sub_orig = Crystal::Ecc::Constant::Kdf.derive_subkey(source_buf, 1_u64, "clonetst", 32)
    sub_clone = Crystal::Ecc::Constant::Kdf.derive_subkey(cloned_buf, 1_u64, "clonetst", 32)
    sub_clone.to_bytes.should eq(sub_orig.to_bytes)
    source_buf.dispose
    source_buf.disposed?.should be_true
    cloned_buf.disposed?.should be_false
    cloned_buf.to_bytes.should eq(raw_payload)
    expect_raises(Crystal::Ecc::Constant::SodiumError) { source_buf.clone_guarded }
    reverse_orig = Crystal::Ecc::Constant::SecureBuffer.from_bytes(raw_payload)
    reverse_clone = reverse_orig.clone_guarded
    reverse_clone.dispose
    reverse_orig.disposed?.should be_false
    reverse_orig.to_bytes.should eq(raw_payload)
    expect_raises(Crystal::Ecc::Constant::SodiumError) { reverse_clone.clone_guarded }
  ensure
    [sub_orig, sub_clone, source_buf, cloned_buf, reverse_orig, reverse_clone].each(&.try(&.dispose))
  end

  # Verifies [FUNC-009]
  it "maintains thread-safe pointer isolation under parallel clone_guarded and disposal races" do
    payload = Bytes.new(32) { |index| (0xF0 - index).to_u8 }
    shared_src = Crystal::Ecc::Constant::SecureBuffer.from_bytes(payload)
    clone_results = Phase3SpecSupport.parallel_race(12) { |_idx| Phase3SpecSupport.clone_snapshot(shared_src) }
    clone_results.each do |outcome|
      raise outcome if outcome.is_a?(Exception)
      outcome[0].should_not eq(0_u64)
      outcome[0].should_not eq(shared_src.pointer.address)
      outcome[1].should eq(payload)
    end
    shared_src.dispose
    race_buf = Crystal::Ecc::Constant::SecureBuffer.from_bytes(payload)
    race_outcomes = Phase3SpecSupport.parallel_race(12) do |worker_idx|
      worker_idx.zero? ? (race_buf.dispose; payload) : Phase3SpecSupport.clone_snapshot(race_buf)[1]
    end
    race_buf.disposed?.should be_true
    race_outcomes.each do |outcome|
      outcome.is_a?(Bytes) ? outcome.should(eq(payload)) : outcome.should(be_a(Crystal::Ecc::Constant::SodiumError))
    end
  end
end

# Verifies [FUNC-009]
describe "Crystal::Ecc::Constant::SharedSecret guarded transfer" do
  # Verifies [FUNC-009]
  it "transfers SharedSecret via to_secure_buffer with single-use auto-disposal and KDF compatibility" do
    alice, bob = Crystal::Ecc::Constant::X25519KeyPair.generate, Crystal::Ecc::Constant::X25519KeyPair.generate
    alice_dh = alice.shared_secret(bob.public_key)
    expected_bytes = bob.shared_secret(alice.public_key).consume
    guarded_dh = alice_dh.to_secure_buffer
    alice_dh.consumed?.should be_true
    alice_dh.disposed?.should be_true
    guarded_dh.size.should eq(32)
    guarded_dh.to_bytes.should eq(expected_bytes)
    derived = Crystal::Ecc::Constant::Kdf.derive_subkey(guarded_dh, 9_u64, "ecdh2kdf", 32)
    derived.size.should eq(32)
    expect_raises(Crystal::Ecc::Constant::SodiumError) { alice_dh.to_secure_buffer }
    expect_raises(Crystal::Ecc::Constant::SodiumError) { alice_dh.consume }
    expect_raises(Crystal::Ecc::Constant::SodiumError) { alice_dh.consume_guarded(&.size) }
    disposed_dh = alice.shared_secret(bob.public_key)
    disposed_dh.dispose
    expect_raises(Crystal::Ecc::Constant::SodiumError) { disposed_dh.to_secure_buffer }
  ensure
    [derived, guarded_dh, alice, bob].each(&.try(&.dispose))
  end

  # Verifies [FUNC-009]
  it "yields a 32-byte SecureBuffer in consume_guarded and disposes both handles on normal or error exit" do
    alice, bob = Crystal::Ecc::Constant::X25519KeyPair.generate, Crystal::Ecc::Constant::X25519KeyPair.generate
    alice_dh = alice.shared_secret(bob.public_key)
    expected_bytes = bob.shared_secret(alice.public_key).consume
    captured_ok : Crystal::Ecc::Constant::SecureBuffer? = nil
    derived = alice_dh.consume_guarded do |guarded_dh|
      captured_ok = guarded_dh
      guarded_dh.to_bytes.should eq(expected_bytes)
      Crystal::Ecc::Constant::Kdf.derive_subkey(guarded_dh, 3_u64, "ecdhgrdk", 32)
    end
    derived.size.should eq(32)
    alice_dh.consumed?.should be_true
    alice_dh.disposed?.should be_true
    (captured_ok || fail("Expected yielded buffer")).disposed?.should be_true
    err_dh = alice.shared_secret(bob.public_key)
    captured_err : Crystal::Ecc::Constant::SecureBuffer? = nil
    expect_raises(Exception, "simulated kdf failure") do
      err_dh.consume_guarded do |guarded_dh|
        captured_err = guarded_dh
        raise "simulated kdf failure"
      end
    end
    err_dh.consumed?.should be_true
    err_dh.disposed?.should be_true
    leaked_ref = captured_err || fail("Expected yielded buffer before raise")
    leaked_ref.disposed?.should be_true
    expect_raises(Crystal::Ecc::Constant::SodiumError) { leaked_ref.to_bytes }
  ensure
    [derived, alice, bob].each(&.try(&.dispose))
  end

  # Verifies [FUNC-009]
  it "rejects repeated or post-dispose consume_guarded and allows strictly one parallel consumer" do
    alice, bob = Crystal::Ecc::Constant::X25519KeyPair.generate, Crystal::Ecc::Constant::X25519KeyPair.generate
    used_dh = alice.shared_secret(bob.public_key)
    used_dh.consume_guarded(&.size).should eq(32)
    block_ran = false
    expect_raises(Crystal::Ecc::Constant::SodiumError) { used_dh.consume_guarded { |_buf| block_ran = true } }
    disposed_dh = alice.shared_secret(bob.public_key)
    disposed_dh.dispose
    expect_raises(Crystal::Ecc::Constant::SodiumError) { disposed_dh.consume_guarded { |_buf| block_ran = true } }
    block_ran.should be_false
    expected_bytes = bob.shared_secret(alice.public_key).consume
    [false, true].each do |use_block|
      race_dh = alice.shared_secret(bob.public_key)
      outcomes = Phase3SpecSupport.parallel_race(10) { |_idx| Phase3SpecSupport.transfer_once(race_dh, use_block) }
      outcomes.compact_map { |item| item.is_a?(Bytes) ? item : nil }.should eq([expected_bytes])
      errs = outcomes.compact_map { |item| item.is_a?(Exception) ? item : nil }
      errs.size.should eq(9)
      errs.each(&.should(be_a(Crystal::Ecc::Constant::SodiumError)))
      race_dh.disposed?.should be_true
    end
  ensure
    [alice, bob].each(&.try(&.dispose))
  end
end

# Verifies [FUNC-009]
describe "Crystal::Ecc::Constant::Sodium.memzero" do
  # Verifies [FUNC-009]
  it "zeroes mutable slices within bounds, ignores empty slices, and rejects read-only slices" do
    full_buf = Bytes.new(64) { |index| ((index + 1) ^ 0xA5).to_u8 }
    Crystal::Ecc::Constant::Sodium.memzero(full_buf).should be_nil
    full_buf.all?(&.zero?).should be_true
    canary_buf = Bytes.new(48, 0xCC_u8)
    Crystal::Ecc::Constant::Sodium.memzero(canary_buf[8, 32]).should be_nil
    canary_buf[0, 8].all?(0xCC_u8).should be_true
    canary_buf[8, 32].all?(0_u8).should be_true
    canary_buf[40, 8].all?(0xCC_u8).should be_true
    null_ro = Slice(UInt8).new(Pointer(UInt8).null, 0, read_only: true)
    [Bytes.empty, Bytes.new(0), "".to_slice, null_ro].each do |empty_slice|
      Crystal::Ecc::Constant::Sodium.memzero(empty_slice).should be_nil
    end
    expect_raises(ArgumentError) { Crystal::Ecc::Constant::Sodium.memzero("immutable-rodata".to_slice) }
    backing = Bytes[0xDE, 0xAD, 0xBE, 0xEF]
    readonly_view = Slice(UInt8).new(backing.to_unsafe, backing.size, read_only: true)
    expect_raises(ArgumentError) { Crystal::Ecc::Constant::Sodium.memzero(readonly_view) }
    backing.should eq(Bytes[0xDE, 0xAD, 0xBE, 0xEF])
  end
end
