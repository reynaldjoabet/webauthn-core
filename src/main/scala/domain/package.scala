package webauthn.domain

import java.time.Instant
import java.util.UUID

import io.circe.Json
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.any.*
import io.github.iltotore.iron.constraint.collection.*
import io.github.iltotore.iron.constraint.numeric.*
import io.github.iltotore.iron.constraint.string.*

// ---------------------------------------------------------------------------
// Generic refined primitives
//
// Text and bytes that go straight to codecs, Base64 and the JCA are subtypes, so
// they can be used as String / Vector[Byte]. Identifiers that are only carried
// around (user handle, credential id, account id, ceremony id), the signature
// counter and the COSE algorithm number are RefinedType, so that one can't be
// passed where another, or a plain value, is expected.
// ---------------------------------------------------------------------------

type NonBlankText = NonBlankText.T
object NonBlankText extends RefinedSubtype[String, Not[Blank]]

type Base64UrlNoPadding = Base64UrlNoPadding.T
object Base64UrlNoPadding extends RefinedSubtype[String, Match["^[A-Za-z0-9_-]*$"]]

type NonEmptyBase64UrlNoPadding = NonEmptyBase64UrlNoPadding.T
object NonEmptyBase64UrlNoPadding extends RefinedSubtype[String, Match["^[A-Za-z0-9_-]+$"]]

type NonEmptyBytes = NonEmptyBytes.T
object NonEmptyBytes extends RefinedSubtype[Vector[Byte], MinLength[1]]

type ChallengeBytes = ChallengeBytes.T
object ChallengeBytes extends RefinedSubtype[Vector[Byte], MinLength[16]]

type UserHandle = UserHandle.T
object UserHandle extends RefinedType[Vector[Byte], MinLength[1] & MaxLength[64]]

type CredentialId = CredentialId.T
object CredentialId extends RefinedType[Vector[Byte], MinLength[1] & MaxLength[1023]]

type Aaguid = Aaguid.T
object Aaguid extends RefinedSubtype[Vector[Byte], FixedLength[16]]

type RpIdHash = RpIdHash.T
object RpIdHash extends RefinedSubtype[Vector[Byte], FixedLength[32]]

/**
  * Signature counter, a 32-bit unsigned integer (§6.1.1).
  */
type SignCount = SignCount.T
object SignCount extends RefinedType[Long, Interval.Closed[0L, 4294967295L]]

type TimeoutMillis = TimeoutMillis.T
object TimeoutMillis extends RefinedSubtype[Long, Positive]

type CoseAlgorithmIdentifier = CoseAlgorithmIdentifier.T
object CoseAlgorithmIdentifier extends RefinedType[Int, Pure] {

  val EdDSA: CoseAlgorithmIdentifier = CoseAlgorithmIdentifier(-8)
  val ES256: CoseAlgorithmIdentifier = CoseAlgorithmIdentifier(-7)
  val RS256: CoseAlgorithmIdentifier = CoseAlgorithmIdentifier(-257)

}

// ---------------------------------------------------------------------------
// Relying Party and user account domain
// ---------------------------------------------------------------------------

type RelyingPartyId = RelyingPartyId.T

/**
  * WebAuthn RP ID.
  *
  * Do not over-validate this with a regex. Actual RP ID validity depends on origin, effective
  * domain, registrable domain suffix, and browser rules.
  */
object RelyingPartyId extends RefinedSubtype[String, Not[Blank]]

type RelyingPartyName = RelyingPartyName.T
object RelyingPartyName extends RefinedSubtype[String, Not[Blank]]

type Origin = Origin.T
object Origin extends RefinedSubtype[String, Not[Blank]]

type UserAccountId = UserAccountId.T
object UserAccountId extends RefinedType[UUID, Pure]

type UserName = UserName.T
object UserName extends RefinedSubtype[String, Not[Blank]]

/**
  * Human-displayable name. WebAuthn allows an empty displayName if no suitable human-palatable name
  * is available, so keep this as String.
  */
type UserDisplayName = String

final case class RelyingParty(
    id: RelyingPartyId,
    name: RelyingPartyName,
    allowedOrigins: Set[Origin]
)

final case class WebAuthnUser(
    accountId: UserAccountId,
    handle: UserHandle,
    name: UserName,
    displayName: UserDisplayName
)

// ---------------------------------------------------------------------------
// WebAuthn enums / DOMString-like values
//
// Closed lists (they change only when this code does) are enums carrying their
// wire value; open lists, where browsers and authenticators may bring values
// this code never names and those should still work, are refined types with
// named constants for the known values.
// ---------------------------------------------------------------------------

enum PublicKeyCredentialType(val value: String) derives CanEqual {

  case PublicKey extends PublicKeyCredentialType("public-key")

  override def toString: String = value

}

object PublicKeyCredentialType {

  def fromString(value: String): Option[PublicKeyCredentialType] =
    values.find(_.value == value)

}

enum ClientDataType(val value: String) derives CanEqual {

  case Create extends ClientDataType("webauthn.create")
  case Get    extends ClientDataType("webauthn.get")

  override def toString: String = value

}

object ClientDataType {

  def fromString(value: String): Option[ClientDataType] =
    values.find(_.value == value)

}

/**
  * Open list: WebAuthn asks clients and RPs to tolerate transports minted after they shipped, so
  * any non-blank value is kept as it arrived.
  */
type AuthenticatorTransport = AuthenticatorTransport.T

object AuthenticatorTransport extends RefinedSubtype[String, Not[Blank]] {

  val Usb: AuthenticatorTransport       = AuthenticatorTransport("usb")
  val Nfc: AuthenticatorTransport       = AuthenticatorTransport("nfc")
  val Ble: AuthenticatorTransport       = AuthenticatorTransport("ble")
  val SmartCard: AuthenticatorTransport = AuthenticatorTransport("smart-card") // WebAuthn L3
  val Hybrid: AuthenticatorTransport    = AuthenticatorTransport("hybrid")     // L3 (L1 "cable")
  val Internal: AuthenticatorTransport  = AuthenticatorTransport("internal")

  val known: Vector[AuthenticatorTransport] = Vector(Usb, Nfc, Ble, SmartCard, Hybrid, Internal)

}

enum AuthenticatorAttachment(val value: String) derives CanEqual {

  case Platform      extends AuthenticatorAttachment("platform")
  case CrossPlatform extends AuthenticatorAttachment("cross-platform")

  override def toString: String = value

}

object AuthenticatorAttachment {

  def fromString(value: String): Option[AuthenticatorAttachment] =
    values.find(_.value == value)

}

enum ResidentKeyRequirement(val value: String) derives CanEqual {

  case Discouraged extends ResidentKeyRequirement("discouraged")
  case Preferred   extends ResidentKeyRequirement("preferred")
  case Required    extends ResidentKeyRequirement("required")

  override def toString: String = value

}

object ResidentKeyRequirement {

  def fromString(value: String): Option[ResidentKeyRequirement] =
    values.find(_.value == value)

}

enum UserVerificationRequirement(val value: String) derives CanEqual {

  case Required    extends UserVerificationRequirement("required")
  case Preferred   extends UserVerificationRequirement("preferred")
  case Discouraged extends UserVerificationRequirement("discouraged")

  override def toString: String = value

}

object UserVerificationRequirement {

  def fromString(value: String): Option[UserVerificationRequirement] =
    values.find(_.value == value)

}

enum AttestationConveyancePreference(val value: String) derives CanEqual {

  case None       extends AttestationConveyancePreference("none")
  case Indirect   extends AttestationConveyancePreference("indirect")
  case Direct     extends AttestationConveyancePreference("direct")
  case Enterprise extends AttestationConveyancePreference("enterprise")

  override def toString: String = value

}

object AttestationConveyancePreference {

  def fromString(value: String): Option[AttestationConveyancePreference] =
    values.find(_.value == value)

}

/**
  * Open list: hints are advisory, so any non-blank value is kept as it arrived.
  */
type PublicKeyCredentialHint = PublicKeyCredentialHint.T

object PublicKeyCredentialHint extends RefinedSubtype[String, Not[Blank]] {

  val SecurityKey: PublicKeyCredentialHint  = PublicKeyCredentialHint("security-key")
  val ClientDevice: PublicKeyCredentialHint = PublicKeyCredentialHint("client-device")
  val Hybrid: PublicKeyCredentialHint       = PublicKeyCredentialHint("hybrid")

  val known: Vector[PublicKeyCredentialHint] = Vector(SecurityKey, ClientDevice, Hybrid)

}

/**
  * An enum although the registry is open: every format needs its own verifier, so a new one is a
  * code change anyway. A format without one is kept as [[Unknown]] and dispatched to
  * [[AttestationStatement.Unrecognized]] rather than rejected at parse time.
  */
enum AttestationStatementFormat derives CanEqual {

  case None
  case Packed
  case Tpm
  case AndroidKey
  case AndroidSafetyNet
  case FidoU2f
  case Apple
  case Compound // WebAuthn L3
  case Unknown(value: String)

  override def toString: String =
    this match {
      case None             => "none"
      case Packed           => "packed"
      case Tpm              => "tpm"
      case AndroidKey       => "android-key"
      case AndroidSafetyNet => "android-safetynet"
      case FidoU2f          => "fido-u2f"
      case Apple            => "apple"
      case Compound         => "compound"
      case Unknown(value)   => value
    }

}

object AttestationStatementFormat {

  /**
    * Total: an unknown value is kept exactly as it arrived, so it round-trips through `toString`.
    */
  def fromString(value: String): AttestationStatementFormat =
    value match {
      case "none"              => AttestationStatementFormat.None
      case "packed"            => Packed
      case "tpm"               => Tpm
      case "android-key"       => AndroidKey
      case "android-safetynet" => AndroidSafetyNet
      case "fido-u2f"          => FidoU2f
      case "apple"             => Apple
      case "compound"          => Compound
      case other               => Unknown(other)
    }

}

enum TokenBindingStatus(val value: String) derives CanEqual {

  case Present   extends TokenBindingStatus("present")
  case Supported extends TokenBindingStatus("supported")

  override def toString: String = value

}

object TokenBindingStatus {

  def fromString(value: String): Option[TokenBindingStatus] =
    values.find(_.value == value)

}

// ---------------------------------------------------------------------------
// Credential generation options: server -> browser
// ---------------------------------------------------------------------------

final case class PublicKeyCredentialRpEntity(
    id: Option[RelyingPartyId],
    name: RelyingPartyName
)

final case class PublicKeyCredentialUserEntity(
    id: UserHandle,
    name: UserName,
    displayName: UserDisplayName
)

final case class PublicKeyCredentialParameters(
    credentialType: PublicKeyCredentialType,
    alg: CoseAlgorithmIdentifier
)

object PublicKeyCredentialParameters {

  val recommended: Vector[PublicKeyCredentialParameters] =
    Vector(
      PublicKeyCredentialParameters(
        credentialType = PublicKeyCredentialType.PublicKey,
        alg = CoseAlgorithmIdentifier.EdDSA
      ),
      PublicKeyCredentialParameters(
        credentialType = PublicKeyCredentialType.PublicKey,
        alg = CoseAlgorithmIdentifier.ES256
      ),
      PublicKeyCredentialParameters(
        credentialType = PublicKeyCredentialType.PublicKey,
        alg = CoseAlgorithmIdentifier.RS256
      )
    )

}

final case class PublicKeyCredentialDescriptor(
    credentialType: PublicKeyCredentialType,
    id: CredentialId,
    transports: Set[AuthenticatorTransport]
)

final case class AuthenticatorSelectionCriteria(
    authenticatorAttachment: Option[AuthenticatorAttachment],
    residentKey: Option[ResidentKeyRequirement],
    requireResidentKey: Boolean,
    userVerification: UserVerificationRequirement
)

object AuthenticatorSelectionCriteria {

  val passkeyPreferred: AuthenticatorSelectionCriteria =
    AuthenticatorSelectionCriteria(
      authenticatorAttachment = None,
      residentKey = Some(ResidentKeyRequirement.Preferred),
      requireResidentKey = false,
      userVerification = UserVerificationRequirement.Preferred
    )

  val platformPasskeyRequired: AuthenticatorSelectionCriteria =
    AuthenticatorSelectionCriteria(
      authenticatorAttachment = Some(AuthenticatorAttachment.Platform),
      residentKey = Some(ResidentKeyRequirement.Required),
      requireResidentKey = true,
      userVerification = UserVerificationRequirement.Required
    )

}

final case class PublicKeyCredentialCreationOptions(
    rp: PublicKeyCredentialRpEntity,
    user: PublicKeyCredentialUserEntity,
    challenge: ChallengeBytes,
    pubKeyCredParams: Vector[PublicKeyCredentialParameters],
    timeout: Option[TimeoutMillis],
    excludeCredentials: Vector[PublicKeyCredentialDescriptor],
    authenticatorSelection: Option[AuthenticatorSelectionCriteria],
    hints: Vector[PublicKeyCredentialHint], // WebAuthn L3 extension
    attestation: AttestationConveyancePreference,
    attestationFormats: Vector[
      AttestationStatementFormat
    ], // WebAuthn L3 extension
    extensions: Option[ClientExtensionInputs]
)

// ---------------------------------------------------------------------------
// Assertion generation options: server -> browser
// ---------------------------------------------------------------------------

final case class PublicKeyCredentialRequestOptions(
    challenge: ChallengeBytes,
    timeout: Option[TimeoutMillis],
    rpId: Option[RelyingPartyId],
    allowCredentials: Vector[PublicKeyCredentialDescriptor],
    userVerification: UserVerificationRequirement,
    hints: Vector[PublicKeyCredentialHint], // WebAuthn L3 extension
    extensions: Option[ClientExtensionInputs]
)

// ---------------------------------------------------------------------------
// Browser response domain: browser -> server
// ---------------------------------------------------------------------------

final case class CollectedClientData(
    typ: ClientDataType,
    challenge: Base64UrlNoPadding,
    origin: Origin,
    crossOrigin: Option[Boolean],
    topOrigin: Option[Origin],         // WebAuthn L3 extension
    tokenBinding: Option[TokenBinding] // WebAuthn L1 legacy; removed in L2
)

final case class TokenBinding(
    status: TokenBindingStatus,
    id: Option[NonBlankText]
)

/**
  * Raw PublicKeyCredential object received during registration.
  *
  * The values here are still raw client output. Verification must parse clientDataJSON,
  * attestationObject, authenticatorData, and the public key.
  */
final case class RegistrationCredentialResponse(
    id: NonEmptyBase64UrlNoPadding,
    rawId: CredentialId,
    credentialType: PublicKeyCredentialType,
    response: AuthenticatorAttestationResponse,
    authenticatorAttachment: Option[AuthenticatorAttachment],
    clientExtensionResults: ClientExtensionOutputs
)

final case class AuthenticatorAttestationResponse(
    clientDataJson: NonEmptyBytes,
    attestationObject: NonEmptyBytes,
    transports: Set[AuthenticatorTransport],
    authenticatorData: Option[NonEmptyBytes],
    publicKey: Option[NonEmptyBytes],
    publicKeyAlgorithm: Option[CoseAlgorithmIdentifier]
)

/**
  * Raw PublicKeyCredential object received during authentication.
  */
final case class AuthenticationCredentialResponse(
    id: NonEmptyBase64UrlNoPadding,
    rawId: CredentialId,
    credentialType: PublicKeyCredentialType,
    response: AuthenticatorAssertionResponse,
    authenticatorAttachment: Option[AuthenticatorAttachment],
    clientExtensionResults: ClientExtensionOutputs
)

final case class AuthenticatorAssertionResponse(
    clientDataJson: NonEmptyBytes,
    authenticatorData: NonEmptyBytes,
    signature: NonEmptyBytes,
    userHandle: Option[UserHandle]
)

// ---------------------------------------------------------------------------
// Parsed authenticator data
// ---------------------------------------------------------------------------

final case class AuthenticatorData(
    rpIdHash: RpIdHash,
    flags: AuthenticatorDataFlags,
    signCount: SignCount,
    attestedCredentialData: Option[AttestedCredentialData],
    extensions: Option[AuthenticatorExtensionOutputs]
)

final case class AuthenticatorDataFlags(
    userPresent: Boolean,
    userVerified: Boolean,
    backupEligible: Boolean,
    backupState: Boolean,
    attestedCredentialDataIncluded: Boolean,
    extensionDataIncluded: Boolean
) {

  def toByte: Byte =
    ((if (userPresent) AuthenticatorDataFlags.UP else 0)
      | (if (userVerified) AuthenticatorDataFlags.UV else 0)
      | (if (backupEligible) AuthenticatorDataFlags.BE else 0)
      | (if (backupState) AuthenticatorDataFlags.BS else 0)
      | (if (attestedCredentialDataIncluded) AuthenticatorDataFlags.AT else 0)
      | (if (extensionDataIncluded) AuthenticatorDataFlags.ED else 0)).toByte

}

object AuthenticatorDataFlags {

  // Bit masks for the authenticator data flags octet (§6.1, Figure 5).
  // inline val: constants folded into toByte / fromByte.
  private inline val UP = 0x01 // user present
  private inline val UV = 0x04 // user verified
  private inline val BE = 0x08 // backup eligible
  private inline val BS = 0x10 // backup state
  private inline val AT = 0x40 // attested credential data included
  private inline val ED = 0x80 // extension data included

  def fromByte(flags: Byte): AuthenticatorDataFlags =
    AuthenticatorDataFlags(
      userPresent = (flags & UP) != 0,
      userVerified = (flags & UV) != 0,
      backupEligible = (flags & BE) != 0,
      backupState = (flags & BS) != 0,
      attestedCredentialDataIncluded = (flags & AT) != 0,
      extensionDataIncluded = (flags & ED) != 0
    )

}

final case class AttestedCredentialData(
    aaguid: Aaguid,
    credentialId: CredentialId,
    /**
      * The parsed COSE public key.
      */
    credentialPublicKey: CoseKey,
    /**
      * The exact COSE-encoded bytes as they appeared in the authenticator data, retained verbatim
      * for storage and signature re-verification.
      */
    credentialPublicKeyBytes: NonEmptyBytes
)

enum CredentialPublicKeyEncoding derives CanEqual {

  case CoseKey
  case SubjectPublicKeyInfo

}

final case class CredentialPublicKey(
    encoding: CredentialPublicKeyEncoding,
    alg: CoseAlgorithmIdentifier,
    bytes: NonEmptyBytes
)

/**
  * A decoded attestationObject: { fmt, authData, attStmt }. The format lives on
  * [[AttestationStatement.format]], which the verifier must confirm matches the `fmt` key read off
  * the wire.
  *
  * `rawAuthData` is the exact authData byte string from the CBOR map: every attestation signature
  * (§8) is computed over `authData || clientDataHash`, so the verbatim bytes must be retained
  * alongside the parsed view.
  */
final case class ParsedAttestationObject(
    authData: AuthenticatorData,
    rawAuthData: NonEmptyBytes,
    attStmt: AttestationStatement
)

// ---------------------------------------------------------------------------
// Stored credential record
// ---------------------------------------------------------------------------

final case class CredentialRecord(
    userAccountId: UserAccountId,
    userHandle: UserHandle,
    rpId: RelyingPartyId,
    credentialType: PublicKeyCredentialType,
    credentialId: CredentialId,
    publicKey: CredentialPublicKey,
    signCount: SignCount,
    uvInitialized: Boolean,
    transports: Set[AuthenticatorTransport],
    backupEligible: Boolean,
    backupState: Boolean,
    attestationObject: Option[NonEmptyBytes],
    attestationClientDataJson: Option[NonEmptyBytes],
    createdAt: Instant,
    lastUsedAt: Option[Instant],
    nickname: Option[NonBlankText]
)

object CredentialRecord {

  def descriptor(record: CredentialRecord): PublicKeyCredentialDescriptor =
    PublicKeyCredentialDescriptor(
      credentialType = record.credentialType,
      id = record.credentialId,
      transports = record.transports
    )

}

// ---------------------------------------------------------------------------
// Ceremony/session state
// ---------------------------------------------------------------------------

type CeremonyId = CeremonyId.T
object CeremonyId extends RefinedType[UUID, Pure]

enum CeremonyKind derives CanEqual {

  case Registration
  case Authentication

}

final case class RegistrationCeremony(
    id: CeremonyId,
    rpId: RelyingPartyId,
    origin: Origin,
    userAccountId: UserAccountId,
    userHandle: UserHandle,
    challenge: ChallengeBytes,
    requestedUserVerification: UserVerificationRequirement,
    attestation: AttestationConveyancePreference,
    createdAt: Instant,
    expiresAt: Instant
)

final case class AuthenticationCeremony(
    id: CeremonyId,
    rpId: RelyingPartyId,
    origin: Origin,
    userAccountId: Option[UserAccountId],
    challenge: ChallengeBytes,
    requestedUserVerification: UserVerificationRequirement,
    allowedCredentialIds: Set[CredentialId],
    createdAt: Instant,
    expiresAt: Instant
)

// ---------------------------------------------------------------------------
// Verification outputs
// ---------------------------------------------------------------------------

final case class VerifiedRegistration(
    ceremony: RegistrationCeremony,
    credentialRecord: CredentialRecord,
    attestation: VerifiedAttestation
)

enum AttestationTrust derives CanEqual {

  case None
  case Self
  case Basic
  case AttestationCa
  case AnonymizationCa
  case Uncertain

}

final case class VerifiedAttestation(
    fmt: AttestationStatementFormat,
    trust: AttestationTrust,
    aaguid: Option[Aaguid]
)

final case class VerifiedAuthentication(
    ceremony: AuthenticationCeremony,
    userAccountId: UserAccountId,
    credentialId: CredentialId,
    newSignCount: SignCount,
    userPresent: Boolean,
    userVerified: Boolean,
    backupEligible: Boolean,
    backupState: Boolean,
    authenticatedAt: Instant
)

// ---------------------------------------------------------------------------
// Domain errors
// ---------------------------------------------------------------------------

enum WebAuthnError derives CanEqual {

  case InvalidBase64Url(value: String, reason: String)
  case InvalidClientData(reason: String)
  case InvalidAuthenticatorData(reason: String)
  case InvalidAttestation(reason: String)
  case InvalidAssertion(reason: String)
  case ChallengeMismatch(expected: ChallengeBytes)
  case OriginNotAllowed(origin: Origin)
  case RelyingPartyIdMismatch(expected: RelyingPartyId)
  case CredentialAlreadyRegistered(id: CredentialId)
  case CredentialNotFound(id: CredentialId)
  case CeremonyNotFound(id: CeremonyId)
  case CeremonyExpired(id: CeremonyId)
  case CredentialTypeMismatch(received: String)
  case UserPresenceRequired
  case UserVerificationRequired
  case UserHandleMismatch(expected: UserHandle)
  case UnsupportedAlgorithm(alg: CoseAlgorithmIdentifier)
  case InvalidSignature
  case SignatureCounterRollback(stored: SignCount, received: SignCount)

  def message: String =
    this match {
      case InvalidBase64Url(_, reason)      => s"Invalid base64url value: $reason"
      case InvalidClientData(reason)        => s"Invalid WebAuthn clientDataJSON: $reason"
      case InvalidAuthenticatorData(reason) => s"Invalid WebAuthn authenticatorData: $reason"
      case InvalidAttestation(reason)       => s"Invalid WebAuthn attestation: $reason"
      case InvalidAssertion(reason)         => s"Invalid WebAuthn assertion: $reason"
      case ChallengeMismatch(_)             =>
        "Returned WebAuthn challenge does not match the ceremony challenge"
      case OriginNotAllowed(origin)         => s"Origin is not allowed for this relying party: $origin"
      case RelyingPartyIdMismatch(expected) => s"Authenticator data does not match RP ID: $expected"
      case CredentialAlreadyRegistered(_)   => "Credential is already registered"
      case CredentialNotFound(_)            => "Credential was not found"
      case CeremonyNotFound(_)              => "WebAuthn ceremony was not found"
      case CeremonyExpired(_)               => "WebAuthn ceremony has expired"
      case CredentialTypeMismatch(received) =>
        s"""Credential type must be "public-key", got: $received"""
      case UserPresenceRequired =>
        "The UP (user present) flag was not set in authenticator data"
      case UserVerificationRequired =>
        "User verification was required but the UV flag was not set"
      case UserHandleMismatch(_) =>
        "Returned user handle does not identify the user who owns the credential"
      case UnsupportedAlgorithm(alg)      => s"COSE algorithm is not supported: $alg"
      case InvalidSignature               => "WebAuthn signature verification failed"
      case SignatureCounterRollback(_, _) =>
        "Received signature counter is lower than or equal to the stored counter"
    }

}

// ---------------------------------------------------------------------------
// Server -> browser JSON DTOs. Keep these boring and close to the browser API.
// Derive jsoniter/zio-json codecs in this layer, not in the domain layer.
// ---------------------------------------------------------------------------

final case class RegistrationStartResponseJson(
    ceremonyId: String,
    publicKey: PublicKeyCredentialCreationOptionsJson
)

final case class AuthenticationStartResponseJson(
    ceremonyId: String,
    publicKey: PublicKeyCredentialRequestOptionsJson
)

final case class PublicKeyCredentialCreationOptionsJson(
    rp: PublicKeyCredentialRpEntityJson,
    user: PublicKeyCredentialUserEntityJson,
    challenge: String,
    pubKeyCredParams: Vector[PublicKeyCredentialParametersJson],
    timeout: Option[Long],
    excludeCredentials: Vector[PublicKeyCredentialDescriptorJson],
    authenticatorSelection: AuthenticatorSelectionCriteriaJson,
    hints: Vector[String],
    attestation: String
)

final case class PublicKeyCredentialRequestOptionsJson(
    challenge: String,
    timeout: Option[Long],
    rpId: String,
    allowCredentials: Vector[PublicKeyCredentialDescriptorJson],
    userVerification: String,
    hints: Vector[String]
)

final case class PublicKeyCredentialRpEntityJson(
    id: String,
    name: String
)

final case class PublicKeyCredentialUserEntityJson(
    id: String,
    name: String,
    displayName: String
)

final case class PublicKeyCredentialParametersJson(
    `type`: String,
    alg: Int
)

final case class PublicKeyCredentialDescriptorJson(
    `type`: String,
    id: String,
    transports: Vector[String]
)

final case class AuthenticatorSelectionCriteriaJson(
    authenticatorAttachment: Option[String],
    residentKey: String,
    requireResidentKey: Boolean,
    userVerification: String
)

// ---------------------------------------------------------------------------
// Browser -> server JSON DTOs. These are untrusted until verified.
// ---------------------------------------------------------------------------

final case class RegistrationFinishRequestJson(
    ceremonyId: String,
    credential: RegistrationResponseJSON
)

final case class AuthenticationFinishRequestJson(
    ceremonyId: String,
    credential: AuthenticationResponseJSON
)

final case class RegistrationResponseJSON(
    id: String,
    rawId: String,
    response: AuthenticatorAttestationResponseJSON,
    authenticatorAttachment: Option[String],
    clientExtensionResults: Map[String, Json],
    `type`: String
)

final case class AuthenticatorAttestationResponseJSON(
    clientDataJSON: String,
    authenticatorData: String,
    transports: Vector[String],
    publicKey: Option[String],
    publicKeyAlgorithm: Int,
    attestationObject: String
)

final case class AuthenticationResponseJSON(
    id: String,
    rawId: String,
    response: AuthenticatorAssertionResponseJSON,
    authenticatorAttachment: Option[String],
    clientExtensionResults: Map[String, Json],
    `type`: String
)

final case class AuthenticatorAssertionResponseJSON(
    clientDataJSON: String,
    authenticatorData: String,
    signature: String,
    userHandle: Option[String]
)
