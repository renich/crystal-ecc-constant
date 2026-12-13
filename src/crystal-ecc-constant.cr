# Top-level Crystal namespace hosting `Crystal::Ecc::Constant`.
module Crystal
  # Elliptic curve cryptography namespace hosting `Crystal::Ecc::Constant`.
  module Ecc
    # Constant-time Elliptic Curve Cryptography backed by libsodium secure memory.
    module Constant
      # The current library version.
      VERSION = "0.2.3"
    end
  end
end

require "./crystal-ecc-constant/lib_sodium"
require "./crystal-ecc-constant/types"
require "./crystal-ecc-constant/sodium"
require "./crystal-ecc-constant/secure_memory"
require "./crystal-ecc-constant/ed25519"
require "./crystal-ecc-constant/ed25519ph"
require "./crystal-ecc-constant/x25519"
require "./crystal-ecc-constant/kdf"
