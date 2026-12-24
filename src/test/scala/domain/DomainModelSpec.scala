package webauthn.domain

class DomainModelSpec extends munit.FunSuite {

  test("closed wire enums round-trip through toString/fromString") {
    for (v <- PublicKeyCredentialType.values)
      assertEquals(PublicKeyCredentialType.fromString(v.toString), Some(v))
    for (v <- ClientDataType.values)
      assertEquals(ClientDataType.fromString(v.toString), Some(v))
    for (v <- AuthenticatorAttachment.values)
      assertEquals(AuthenticatorAttachment.fromString(v.toString), Some(v))
    for (v <- ResidentKeyRequirement.values)
      assertEquals(ResidentKeyRequirement.fromString(v.toString), Some(v))
    for (v <- UserVerificationRequirement.values)
      assertEquals(UserVerificationRequirement.fromString(v.toString), Some(v))
    for (v <- AttestationConveyancePreference.values)
      assertEquals(
        AttestationConveyancePreference.fromString(v.toString),
        Some(v)
      )
    for (v <- TokenBindingStatus.values)
      assertEquals(TokenBindingStatus.fromString(v.toString), Some(v))
    for (v <- LargeBlobSupport.values)
      assertEquals(LargeBlobSupport.fromString(v.toString), Some(v))
  }

  test("closed wire enums reject unknown values") {
    assertEquals(PublicKeyCredentialType.fromString("password"), None)
    assertEquals(ClientDataType.fromString("webauthn.payment"), None)
    assertEquals(UserVerificationRequirement.fromString("Required"), None)
  }

  test("open lists keep values they don't name, exactly as they arrived") {
    for (v <- AuthenticatorTransport.known)
      assertEquals(AuthenticatorTransport.either(v.value), Right(v))
    assertEquals(AuthenticatorTransport.either("quantum").map(_.value: String), Right("quantum"))
    assert(AuthenticatorTransport.either(" ").isLeft, "a blank transport must be rejected")

    for (v <- PublicKeyCredentialHint.known)
      assertEquals(PublicKeyCredentialHint.either(v.value), Right(v))
    assertEquals(PublicKeyCredentialHint.either("Watch").map(_.value: String), Right("Watch"))
    assert(PublicKeyCredentialHint.either("").isLeft, "an empty hint must be rejected")
  }

  test("attestation formats round-trip, unknown ones without changing case") {
    val formats = List(
      AttestationStatementFormat.None,
      AttestationStatementFormat.Packed,
      AttestationStatementFormat.Tpm,
      AttestationStatementFormat.AndroidKey,
      AttestationStatementFormat.AndroidSafetyNet,
      AttestationStatementFormat.FidoU2f,
      AttestationStatementFormat.Apple,
      AttestationStatementFormat.Compound,
      AttestationStatementFormat.Unknown("Acme-HSM")
    )
    for (v <- formats)
      assertEquals(AttestationStatementFormat.fromString(v.toString), v)
    assertEquals(
      AttestationStatementFormat.fromString("acme-hsm"),
      AttestationStatementFormat.Unknown("acme-hsm")
    )
  }

  test("each attestation statement reports its own format") {
    val bytes = NonEmptyBytes.either(Vector[Byte](1)).fold(fail(_), identity)
    assertEquals(AttestationStatement.None.format, AttestationStatementFormat.None)
    assertEquals(
      AttestationStatement.FidoU2f(bytes, Vector(bytes)).format,
      AttestationStatementFormat.FidoU2f
    )
    val unknown = AttestationStatementFormat.Unknown("acme-hsm")
    assertEquals(AttestationStatement.Unrecognized(unknown, bytes).format, unknown)
  }

  test("authenticator data flags round-trip through their flags octet") {
    // §6.1: UP=0x01, UV=0x04, BE=0x08, BS=0x10, AT=0x40, ED=0x80
    assertEquals(
      AuthenticatorDataFlags.fromByte(0x45.toByte),
      AuthenticatorDataFlags(
        userPresent = true,
        userVerified = true,
        backupEligible = false,
        backupState = false,
        attestedCredentialDataIncluded = true,
        extensionDataIncluded = false
      )
    )
    for (raw <- 0 to 255) {
      val flags = AuthenticatorDataFlags.fromByte(raw.toByte)
      // Reserved bits (0x02, 0x20) are dropped; the defined bits round-trip.
      assertEquals(flags.toByte, (raw & 0xdd).toByte)
    }
  }

  test("credProtect policy round-trips through its CTAP2 label") {
    for (v <- CredentialProtectionPolicy.values)
      assertEquals(CredentialProtectionPolicy.fromLabel(v.label), Some(v))
    assertEquals(CredentialProtectionPolicy.fromLabel(0), None)
    assertEquals(CredentialProtectionPolicy.fromLabel(4), None)
  }

  test("SignCount is bounded to uint32") {
    assert(SignCount.either(0L).isRight)
    assert(SignCount.either(4294967295L).isRight)
    assert(SignCount.either(-1L).isLeft)
    assert(SignCount.either(4294967296L).isLeft)
  }

  test("CoseKey.ec2 enforces fixed-width coordinates and rejects Ed25519") {
    val p256    = CoseEllipticCurve.P256
    val es256   = CoseAlgorithm.ES256.identifier
    val coord32 = Vector.fill[Byte](32)(1)

    assert(CoseKey.ec2(es256, p256, coord32, coord32).isRight)
    assert(CoseKey.ec2(es256, p256, coord32.tail, coord32).isLeft)
    assert(CoseKey.ec2(es256, p256, coord32, coord32 :+ 1.toByte).isLeft)
    assert(
      CoseKey
        .ec2(es256, CoseEllipticCurve.Ed25519, coord32, coord32)
        .isLeft
    )
  }

  test("CoseAlgorithm identifiers round-trip") {
    for (alg <- CoseAlgorithm.values)
      assertEquals(CoseAlgorithm.fromIdentifier(alg.identifier), Some(alg))
    assertEquals(
      CoseAlgorithm.fromIdentifier(CoseAlgorithmIdentifier(0)),
      None
    )
  }

}
