package webauthn.crypto

import java.security.SecureRandom

import webauthn.domain.ChallengeBytes

/**
  * Cryptographically secure challenge generation (WebAuthn §13.4.3 recommends at least 16 bytes of
  * entropy; 32 is a common default).
  */
object Challenges {

  /**
    * Minimum challenge length the spec recommends.
    */
  inline val MinLength = 16

  /**
    * Default challenge length used when none is specified.
    */
  inline val DefaultLength = 32

  private val random = new SecureRandom()

  def generate(length: Int = DefaultLength): ChallengeBytes = {
    require(
      length >= MinLength,
      s"challenge must be at least $MinLength bytes, got $length"
    )
    val buffer = new Array[Byte](length)
    random.nextBytes(buffer)
    // assume: the length was checked above.
    ChallengeBytes.assume(buffer.toVector)
  }

}
