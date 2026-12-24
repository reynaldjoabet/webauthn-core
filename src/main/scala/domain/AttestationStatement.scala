package webauthn.domain

// ---------------------------------------------------------------------------
// Attestation statement formats (WebAuthn L2 §8).
//
// The attestationObject CBOR map is { fmt, authData, attStmt }. `attStmt` is a
// format-specific map; modelling it as a closed ADT (rather than opaque CBOR)
// lets the attestation verifier dispatch on the format and read exactly the
// members each format defines. `x5c` chains are DER certificates, leaf-first.
// ---------------------------------------------------------------------------

enum AttestationStatement derives CanEqual {

  /**
    * §8.2 Packed. `x5c` is empty for self attestation (sig made with the credential private key)
    * and non-empty for Basic/AttCA attestation.
    */
  case Packed(
      alg: CoseAlgorithmIdentifier,
      sig: NonEmptyBytes,
      x5c: Vector[NonEmptyBytes]
  )

  /**
    * §8.3 TPM. `certInfo` is a TPMS_ATTEST and `pubArea` a TPMT_PUBLIC.
    */
  case Tpm(
      ver: NonBlankText,
      alg: CoseAlgorithmIdentifier,
      sig: NonEmptyBytes,
      x5c: Vector[NonEmptyBytes],
      certInfo: NonEmptyBytes,
      pubArea: NonEmptyBytes
  )

  /**
    * §8.4 Android Key Attestation.
    */
  case AndroidKey(
      alg: CoseAlgorithmIdentifier,
      sig: NonEmptyBytes,
      x5c: Vector[NonEmptyBytes]
  )

  /**
    * §8.5 Android SafetyNet. `response` is the SafetyNet JWS, UTF-8 bytes.
    */
  case AndroidSafetyNet(
      ver: NonBlankText,
      response: NonEmptyBytes
  )

  /**
    * §8.6 FIDO U2F. `x5c` always holds exactly the attestation certificate.
    */
  case FidoU2f(
      sig: NonEmptyBytes,
      x5c: Vector[NonEmptyBytes]
  )

  /**
    * §8.8 Apple Anonymous. The nonce is verified from the leaf cert extension; there is no
    * signature member.
    */
  case Apple(
      x5c: Vector[NonEmptyBytes]
  )

  /**
    * §8.7 None. Empty attStmt map.
    */
  case None

  /**
    * An attestation format this library does not model; the raw attStmt CBOR is retained so callers
    * can still inspect or reject it. `fmt` is the format as read off the wire.
    */
  case Unrecognized(
      fmt: AttestationStatementFormat,
      attStmt: NonEmptyBytes
  )

  def format: AttestationStatementFormat =
    this match {
      case _: Packed            => AttestationStatementFormat.Packed
      case _: Tpm               => AttestationStatementFormat.Tpm
      case _: AndroidKey        => AttestationStatementFormat.AndroidKey
      case _: AndroidSafetyNet  => AttestationStatementFormat.AndroidSafetyNet
      case _: FidoU2f           => AttestationStatementFormat.FidoU2f
      case _: Apple             => AttestationStatementFormat.Apple
      case None                 => AttestationStatementFormat.None
      case Unrecognized(fmt, _) => fmt
    }

}
