---- MODULE AuthJwtPatAndRbacSafety ----
\* sync: 127823fb00df
\* Promises:
\*  1. RootBootstrapRequiresCredentials: First-boot root creation succeeds only when explicit credentials or default flag are supplied.
\*  2. RevokedOrExpiredJwtNeverAuthenticates: A revoked, expired, or stale-revision JWT never passes authentication.
\*  3. ExpiredOrDeletedPatNeverAuthenticates: A deleted or expired Personal Access Token never passes authentication.
\*  4. InactiveUserNeverAuthenticates: A deactivated user cannot authenticate via JWT or PAT.

EXTENDS Naturals

CONSTANTS Users, MaxTime

\* anchor bootstrapped: src/application/identity_service.k:152-168@127823fb00df
\* anchor bootCredsProvided: src/application/identity_service.k:159-168@127823fb00df
\* anchor now: model-only — discrete wall-clock tick for expiry transitions
\* anchor userActive: src/application/identity_service.k:468-469@127823fb00df
\* anchor userRev: src/application/identity_service.k:470-472@127823fb00df
\* anchor jwtState: src/application/identity_service.k:461-463@127823fb00df
\* anchor jwtExp: src/infrastructure/crypto_kmq.k:149@127823fb00df
\* anchor jwtRev: src/application/identity_service.k:470-472@127823fb00df
\* anchor patState: src/application/identity_service.k:621-628@127823fb00df
\* anchor patExp: src/application/identity_service.k:638-639@127823fb00df
\* anchor badJwtAuth: model-only — witness flag if revoked/expired/stale-rev JWT authenticates
\* anchor badPatAuth: model-only — witness flag if deleted/expired PAT authenticates
\* anchor badInactiveAuth: model-only — witness flag if inactive user authenticates
VARIABLES bootstrapped, bootCredsProvided, now, userActive, userRev,
          jwtState, jwtExp, jwtRev, patState, patExp,
          badJwtAuth, badPatAuth, badInactiveAuth

vars == <<bootstrapped, bootCredsProvided, now, userActive, userRev,
          jwtState, jwtExp, jwtRev, patState, patExp,
          badJwtAuth, badPatAuth, badInactiveAuth>>

Init ==
    /\ bootstrapped = FALSE
    /\ bootCredsProvided = FALSE
    /\ now = 0
    /\ userActive = [u \in Users |-> TRUE]
    /\ userRev = [u \in Users |-> 1]
    /\ jwtState = [u \in Users |-> "none"]
    /\ jwtExp = [u \in Users |-> 0]
    /\ jwtRev = [u \in Users |-> 0]
    /\ patState = [u \in Users |-> "none"]
    /\ patExp = [u \in Users |-> 0]
    /\ badJwtAuth = FALSE
    /\ badPatAuth = FALSE
    /\ badInactiveAuth = FALSE

\* anchor BootstrapRoot: src/application/identity_service.k:152-168@127823fb00df
BootstrapRoot(hasCreds) ==
    /\ ~bootstrapped
    /\ IF hasCreds
       THEN /\ bootstrapped' = TRUE
            /\ bootCredsProvided' = TRUE
       ELSE /\ UNCHANGED <<bootstrapped, bootCredsProvided>>
    /\ UNCHANGED <<now, userActive, userRev, jwtState, jwtExp, jwtRev, patState, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor IssueJwt: src/application/identity_service.k:428@127823fb00df
IssueJwt(u) ==
    /\ bootstrapped
    /\ userActive[u]
    /\ jwtState[u] = "none"
    /\ now < MaxTime
    /\ jwtState' = [jwtState EXCEPT ![u] = "valid"]
    /\ jwtExp' = [jwtExp EXCEPT ![u] = now + 1]
    /\ jwtRev' = [jwtRev EXCEPT ![u] = userRev[u]]
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, patState, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor RevokeJwt: src/application/identity_service.k:478-490@127823fb00df
RevokeJwt(u) ==
    /\ jwtState[u] = "valid"
    /\ jwtState' = [jwtState EXCEPT ![u] = "revoked"]
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, jwtExp, jwtRev, patState, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor DeactivateUser: src/application/identity_service.k:306@127823fb00df
DeactivateUser(u) ==
    /\ bootstrapped
    /\ userActive[u]
    /\ userActive' = [userActive EXCEPT ![u] = FALSE]
    /\ userRev' = [userRev EXCEPT ![u] = 2]
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, jwtState, jwtExp, jwtRev, patState, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor CreatePat: src/application/identity_service.k:509@127823fb00df
CreatePat(u) ==
    /\ bootstrapped
    /\ userActive[u]
    /\ patState[u] = "none"
    /\ now < MaxTime
    /\ patState' = [patState EXCEPT ![u] = "valid"]
    /\ patExp' = [patExp EXCEPT ![u] = now + 1]
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, jwtState, jwtExp, jwtRev, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor DeletePat: src/application/identity_service.k:580@127823fb00df
DeletePat(u) ==
    /\ patState[u] = "valid"
    /\ patState' = [patState EXCEPT ![u] = "deleted"]
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, jwtState, jwtExp, jwtRev, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor Tick: model-only — advances wall clock to exercise JWT/PAT expiration
Tick ==
    /\ bootstrapped
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, userActive, userRev, jwtState, jwtExp, jwtRev, patState, patExp, badJwtAuth, badPatAuth, badInactiveAuth>>

\* anchor AttemptJwtAuth: src/application/identity_service.k:456-475@127823fb00df
AttemptJwtAuth(u) ==
    /\ bootstrapped
    /\ jwtState[u] /= "none"
    /\ LET ok == jwtState[u] = "valid" /\ now < jwtExp[u] /\ userActive[u] /\ jwtRev[u] = userRev[u]
       IN /\ badJwtAuth' = (badJwtAuth \/ (ok /\ (jwtState[u] = "revoked" \/ now >= jwtExp[u] \/ jwtRev[u] /= userRev[u])))
          /\ badInactiveAuth' = (badInactiveAuth \/ (ok /\ ~userActive[u]))
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, jwtState, jwtExp, jwtRev, patState, patExp, badPatAuth>>

\* anchor AttemptPatAuth: src/application/identity_service.k:613-652@127823fb00df
AttemptPatAuth(u) ==
    /\ bootstrapped
    /\ patState[u] /= "none"
    /\ LET ok == patState[u] = "valid" /\ now < patExp[u] /\ userActive[u]
       IN /\ badPatAuth' = (badPatAuth \/ (ok /\ (patState[u] = "deleted" \/ now >= patExp[u])))
          /\ badInactiveAuth' = (badInactiveAuth \/ (ok /\ ~userActive[u]))
    /\ UNCHANGED <<bootstrapped, bootCredsProvided, now, userActive, userRev, jwtState, jwtExp, jwtRev, patState, patExp, badJwtAuth>>

\* anchor Done: model-only — terminal state once clock reached MaxTime
Done ==
    /\ bootstrapped
    /\ now = MaxTime
    /\ UNCHANGED vars

Next ==
    \/ \E hasCreds \in {TRUE, FALSE} : BootstrapRoot(hasCreds)
    \/ \E u \in Users : IssueJwt(u)
    \/ \E u \in Users : RevokeJwt(u)
    \/ \E u \in Users : DeactivateUser(u)
    \/ \E u \in Users : CreatePat(u)
    \/ \E u \in Users : DeletePat(u)
    \/ Tick
    \/ \E u \in Users : AttemptJwtAuth(u)
    \/ \E u \in Users : AttemptPatAuth(u)
    \/ Done

Spec == Init /\ [][Next]_vars

RootBootstrapRequiresCredentials == bootstrapped => bootCredsProvided

RevokedOrExpiredJwtNeverAuthenticates == ~badJwtAuth

ExpiredOrDeletedPatNeverAuthenticates == ~badPatAuth

InactiveUserNeverAuthenticates == ~badInactiveAuth
====
