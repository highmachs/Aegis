// Quint specification for AEGIS Admin Queue, Lock Sub-Machine, and Recovery State Machine (PRD 4, 5, 11.5, LM-8).
module admin_recovery {
  type State = IDLE | SCHEDULED | READY
  type AdminKind = ROTATE_OWNER | ADD_GUARDIAN | REMOVE_GUARDIAN | RAISE_THRESHOLD | LOWER_THRESHOLD | TIGHTEN_DELAY | LOOSEN_DELAY

  pure val MIN_ADMIN_DELAY: int = 86400
  pure val ADMIN_EXPIRY: int = 1209600

  var now: int
  var lockedUntil: int
  var recoveryState: State
  var recoveryNonce: int
  var executeAfter: int
  var expiresAt: int
  var lockedAtInit: bool
  var guardianSetVersion: int
  var pendingGuardianSetVersion: int
  var ownerEpoch: int
  var sessionEpoch: int
  var adminEpoch: int
  var adminDelay: int
  var recoveryDelay: int
  var recoveryExpiry: int
  var lockDuration: int
  var nextOpId: int
  var adminQueue: int -> { readyAt: int, expiresAt: int, epoch: int, kind: AdminKind, executed: bool, cancelled: bool }

  action init = all {
    now' = 1000,
    lockedUntil' = 0,
    recoveryState' = IDLE,
    recoveryNonce' = 0,
    executeAfter' = 0,
    expiresAt' = 0,
    lockedAtInit' = false,
    guardianSetVersion' = 1,
    pendingGuardianSetVersion' = 0,
    ownerEpoch' = 1,
    sessionEpoch' = 1,
    adminEpoch' = 1,
    adminDelay' = 259200,
    recoveryDelay' = 259200,
    recoveryExpiry' = 604800,
    lockDuration' = 172800,
    nextOpId' = 1,
    adminQueue' = Map(),
  }

  def isLocked: bool = lockedUntil > now

  action stepTime(delta: int): bool = all {
    delta > 0,
    now' = now + delta,
    lockedUntil' = lockedUntil,
    recoveryState' = recoveryState,
    recoveryNonce' = recoveryNonce,
    executeAfter' = executeAfter,
    expiresAt' = expiresAt,
    lockedAtInit' = lockedAtInit,
    guardianSetVersion' = guardianSetVersion,
    pendingGuardianSetVersion' = pendingGuardianSetVersion,
    ownerEpoch' = ownerEpoch,
    sessionEpoch' = sessionEpoch,
    adminEpoch' = adminEpoch,
    adminDelay' = adminDelay,
    recoveryDelay' = recoveryDelay,
    recoveryExpiry' = recoveryExpiry,
    lockDuration' = lockDuration,
    nextOpId' = nextOpId,
    adminQueue' = adminQueue,
  }

  action guardianLock: bool = all {
    not(isLocked),
    lockedUntil' = now + lockDuration,
    now' = now,
    recoveryState' = recoveryState,
    recoveryNonce' = recoveryNonce,
    executeAfter' = executeAfter,
    expiresAt' = expiresAt,
    lockedAtInit' = lockedAtInit,
    guardianSetVersion' = guardianSetVersion,
    pendingGuardianSetVersion' = pendingGuardianSetVersion,
    ownerEpoch' = ownerEpoch,
    sessionEpoch' = sessionEpoch,
    adminEpoch' = adminEpoch,
    adminDelay' = adminDelay,
    recoveryDelay' = recoveryDelay,
    recoveryExpiry' = recoveryExpiry,
    lockDuration' = lockDuration,
    nextOpId' = nextOpId,
    adminQueue' = adminQueue,
  }

  action initiateRecovery: bool = all {
    recoveryState == IDLE,
    val ea = now + recoveryDelay
    val ex = ea + recoveryExpiry
    val wasLocked = isLocked
    all {
      recoveryState' = SCHEDULED,
      executeAfter' = ea,
      expiresAt' = ex,
      lockedAtInit' = wasLocked,
      lockedUntil' = if (wasLocked and (ex + 1) > lockedUntil) ex + 1 else lockedUntil,
      pendingGuardianSetVersion' = guardianSetVersion,
      now' = now,
      recoveryNonce' = recoveryNonce,
      guardianSetVersion' = guardianSetVersion,
      ownerEpoch' = ownerEpoch,
      sessionEpoch' = sessionEpoch,
      adminEpoch' = adminEpoch,
      adminDelay' = adminDelay,
      recoveryDelay' = recoveryDelay,
      recoveryExpiry' = recoveryExpiry,
      lockDuration' = lockDuration,
      nextOpId' = nextOpId,
      adminQueue' = adminQueue,
    }
  }

  action executeRecovery: bool = all {
    recoveryState != IDLE,
    now >= executeAfter,
    now <= expiresAt,
    pendingGuardianSetVersion == guardianSetVersion,
    recoveryState' = IDLE,
    ownerEpoch' = ownerEpoch + 1,
    sessionEpoch' = sessionEpoch + 1,
    adminEpoch' = adminEpoch + 1,
    recoveryNonce' = recoveryNonce + 1,
    lockedUntil' = 0,
    lockedAtInit' = false,
    executeAfter' = 0,
    expiresAt' = 0,
    now' = now,
    guardianSetVersion' = guardianSetVersion,
    pendingGuardianSetVersion' = 0,
    adminDelay' = adminDelay,
    recoveryDelay' = recoveryDelay,
    recoveryExpiry' = recoveryExpiry,
    lockDuration' = lockDuration,
    nextOpId' = nextOpId,
    adminQueue' = adminQueue,
  }

  action cancelRecoveryByOwner: bool = all {
    recoveryState != IDLE,
    not(isLocked),
    recoveryState' = IDLE,
    recoveryNonce' = recoveryNonce + 1,
    lockedAtInit' = false,
    executeAfter' = 0,
    expiresAt' = 0,
    now' = now,
    lockedUntil' = lockedUntil,
    guardianSetVersion' = guardianSetVersion,
    pendingGuardianSetVersion' = 0,
    ownerEpoch' = ownerEpoch,
    sessionEpoch' = sessionEpoch,
    adminEpoch' = adminEpoch,
    adminDelay' = adminDelay,
    recoveryDelay' = recoveryDelay,
    recoveryExpiry' = recoveryExpiry,
    lockDuration' = lockDuration,
    nextOpId' = nextOpId,
    adminQueue' = adminQueue,
  }

  action pruneExpiredRecovery: bool = all {
    recoveryState != IDLE,
    now > expiresAt,
    recoveryState' = IDLE,
    recoveryNonce' = recoveryNonce + 1,
    lockedAtInit' = false,
    executeAfter' = 0,
    expiresAt' = 0,
    now' = now,
    lockedUntil' = lockedUntil,
    guardianSetVersion' = guardianSetVersion,
    pendingGuardianSetVersion' = 0,
    ownerEpoch' = ownerEpoch,
    sessionEpoch' = sessionEpoch,
    adminEpoch' = adminEpoch,
    adminDelay' = adminDelay,
    recoveryDelay' = recoveryDelay,
    recoveryExpiry' = recoveryExpiry,
    lockDuration' = lockDuration,
    nextOpId' = nextOpId,
    adminQueue' = adminQueue,
  }

  action step = {
    nondet delta = 1.to(604800).oneOf()
    any {
      stepTime(delta),
      guardianLock,
      initiateRecovery,
      executeRecovery,
      cancelRecoveryByOwner,
      pruneExpiredRecovery,
    }
  }

  // Safety invariants (INV-ADM-4, INV-REC-3, INV-REC-9)
  val invAdminDelayFloor: bool = adminDelay >= MIN_ADMIN_DELAY and recoveryDelay >= MIN_ADMIN_DELAY
  val invLockPersistsDuringRecovery: bool = (recoveryState != IDLE and lockedAtInit and now <= expiresAt) implies isLocked
  val invNonNegativeNonce: bool = recoveryNonce >= 0
  val allInvariants: bool = invAdminDelayFloor and invLockPersistsDuringRecovery and invNonNegativeNonce
}
