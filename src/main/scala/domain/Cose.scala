package webauthn.domain

// ---------------------------------------------------------------------------
// COSE keys and algorithms (RFC 8152 / RFC 9052), as referenced by WebAuthn
// §5.8.5 (credentialPublicKey) and §6.5.6 (signature verification).
//
// The credentialPublicKey in attested credential data is a CBOR-encoded COSE
// key. To verify assertions/attestations a relying party must read the actual
// key material, not just hold the opaque bytes — these types model that.
// ---------------------------------------------------------------------------

/**
  * COSE key type, the CBOR `kty` label (RFC 9053 §7).
  */
enum CoseKeyType(val label: Int) derives CanEqual {

  case Okp extends CoseKeyType(1) // Octet Key Pair (Ed25519, etc.)
  case Ec2 extends CoseKeyType(2) // Double-coordinate elliptic curve
  case Rsa extends CoseKeyType(3) // RSA

}

object CoseKeyType {

  def fromLabel(label: Int): Option[CoseKeyType] =
    values.find(_.label == label)

}

/**
  * COSE elliptic curve, the CBOR `crv` label (IANA COSE Elliptic Curves).
  */
enum CoseEllipticCurve(val label: Int) derives CanEqual {

  case P256      extends CoseEllipticCurve(1) // NIST P-256 (secp256r1)
  case P384      extends CoseEllipticCurve(2) // NIST P-384 (secp384r1)
  case P521      extends CoseEllipticCurve(3) // NIST P-521 (secp521r1)
  case Ed25519   extends CoseEllipticCurve(6) // Ed25519 for use with EdDSA
  case Secp256k1 extends CoseEllipticCurve(8) // secp256k1

}

object CoseEllipticCurve {

  def fromLabel(label: Int): Option[CoseEllipticCurve] =
    values.find(_.label == label)

}

/**
  * Registered COSE algorithms relevant to WebAuthn (IANA COSE Algorithms).
  *
  * This is the closed set of algorithms a relying party can actually verify. The wire value remains
  * a raw [[CoseAlgorithmIdentifier]] so unknown algorithms round-trip without loss; map to this
  * enum when dispatching verification logic.
  */
enum CoseAlgorithm(val identifier: CoseAlgorithmIdentifier, val keyType: CoseKeyType)
    derives CanEqual {

  case EdDSA  extends CoseAlgorithm(CoseAlgorithmIdentifier(-8), CoseKeyType.Okp)
  case ES256  extends CoseAlgorithm(CoseAlgorithmIdentifier(-7), CoseKeyType.Ec2)
  case ES384  extends CoseAlgorithm(CoseAlgorithmIdentifier(-35), CoseKeyType.Ec2)
  case ES512  extends CoseAlgorithm(CoseAlgorithmIdentifier(-36), CoseKeyType.Ec2)
  case ES256K extends CoseAlgorithm(CoseAlgorithmIdentifier(-47), CoseKeyType.Ec2)
  case RS256  extends CoseAlgorithm(CoseAlgorithmIdentifier(-257), CoseKeyType.Rsa)
  case RS384  extends CoseAlgorithm(CoseAlgorithmIdentifier(-258), CoseKeyType.Rsa)
  case RS512  extends CoseAlgorithm(CoseAlgorithmIdentifier(-259), CoseKeyType.Rsa)
  case PS256  extends CoseAlgorithm(CoseAlgorithmIdentifier(-37), CoseKeyType.Rsa)
  case PS384  extends CoseAlgorithm(CoseAlgorithmIdentifier(-38), CoseKeyType.Rsa)
  case PS512  extends CoseAlgorithm(CoseAlgorithmIdentifier(-39), CoseKeyType.Rsa)
  case RS1    extends CoseAlgorithm(CoseAlgorithmIdentifier(-65535), CoseKeyType.Rsa)

}

object CoseAlgorithm {

  def fromIdentifier(id: CoseAlgorithmIdentifier): Option[CoseAlgorithm] =
    values.find(_.identifier.value == id.value)

}

/**
  * A parsed COSE public key (RFC 9053). Carries the structured key material a relying party needs
  * to verify a signature, alongside the algorithm the authenticator declared for it. The raw CBOR
  * encoding is retained separately in [[AttestedCredentialData]] for storage / re-verification.
  */
enum CoseKey {

  /**
    * Double-coordinate EC key (kty = EC2). `x`/`y` are the uncompressed, unsigned, fixed-width
    * coordinates per the curve.
    */
  case Ec2(
      alg: CoseAlgorithmIdentifier,
      curve: CoseEllipticCurve,
      x: NonEmptyBytes,
      y: NonEmptyBytes
  )

  /**
    * Octet key pair (kty = OKP), e.g. Ed25519. `x` is the public key.
    */
  case Okp(
      alg: CoseAlgorithmIdentifier,
      curve: CoseEllipticCurve,
      x: NonEmptyBytes
  )

  /**
    * RSA key (kty = RSA). `modulus` (n) and `exponent` (e) are big-endian, unsigned.
    */
  case Rsa(
      alg: CoseAlgorithmIdentifier,
      modulus: NonEmptyBytes,
      exponent: NonEmptyBytes
  )

  /**
    * The algorithm the authenticator bound to this key (the COSE `alg`), regardless of key type.
    */
  def algorithm: CoseAlgorithmIdentifier =
    this match {
      case k: Ec2 => k.alg
      case k: Okp => k.alg
      case k: Rsa => k.alg
    }

  def keyType: CoseKeyType =
    this match {
      case _: Ec2 => CoseKeyType.Ec2
      case _: Okp => CoseKeyType.Okp
      case _: Rsa => CoseKeyType.Rsa
    }

}

object CoseKey {

  /**
    * Size, in bytes, of a single field element / coordinate for a curve.
    */
  def coordinateSize(curve: CoseEllipticCurve): Int =
    curve match {
      case CoseEllipticCurve.P256 | CoseEllipticCurve.Secp256k1 => 32
      case CoseEllipticCurve.P384                               => 48
      case CoseEllipticCurve.P521                               => 66
      case CoseEllipticCurve.Ed25519                            => 32
    }

  /**
    * Build an EC2 key, validating that each coordinate is non-empty and the exact fixed width the
    * curve requires.
    */
  def ec2(
      alg: CoseAlgorithmIdentifier,
      curve: CoseEllipticCurve,
      x: Vector[Byte],
      y: Vector[Byte]
  ): Either[String, CoseKey] =
    if (curve == CoseEllipticCurve.Ed25519)
      Left("Ed25519 is not a valid EC2 curve")
    else
      for {
        _  <- checkSize("EC2 x", curve, x)
        _  <- checkSize("EC2 y", curve, y)
        rx <- NonEmptyBytes.either(x)
        ry <- NonEmptyBytes.either(y)
      } yield Ec2(alg, curve, rx, ry)

  /**
    * Build an Ed25519 OKP key, validating the 32-byte public key.
    */
  def okpEd25519(
      alg: CoseAlgorithmIdentifier,
      x: Vector[Byte]
  ): Either[String, CoseKey] =
    for {
      _  <- checkSize("OKP x", CoseEllipticCurve.Ed25519, x)
      rx <- NonEmptyBytes.either(x)
    } yield Okp(alg, CoseEllipticCurve.Ed25519, rx)

  /**
    * Build an RSA key from big-endian, unsigned modulus and exponent.
    */
  def rsa(
      alg: CoseAlgorithmIdentifier,
      modulus: Vector[Byte],
      exponent: Vector[Byte]
  ): Either[String, CoseKey] =
    for {
      n <- NonEmptyBytes.either(modulus)
      e <- NonEmptyBytes.either(exponent)
    } yield Rsa(alg, n, e)

  private def checkSize(
      label: String,
      curve: CoseEllipticCurve,
      bytes: Vector[Byte]
  ): Either[String, Unit] = {
    val expected = coordinateSize(curve)
    if (bytes.length == expected) Right(())
    else Left(s"$label must be $expected bytes for $curve, got ${bytes.length}")
  }

}
