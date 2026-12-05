// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Security credits (plain comment: solc NatSpec rejects inline `@handle` tokens as unknown tags):
//   #43 toy-profile downgrade + unbound `root0` commitment -> reported by @DikaCream
/// @title LeanPcs8288Verifier
/// @notice Verified on-chain EIP-8288 + leanPCS (WHIR over KoalaBear^5) batch verifier.
/// @dev Supports 128-bit production soundness profiles (MCA-128 default, Johnson-128)
///      using SWAR packed uint256 arithmetic (5 x 31-bit KoalaBear limbs at 32-bit lanes)
///      over F_{p^5} = F_p[X] / (X^5 + X^2 - 1), p = 2130706433.
///      Caches verified `depsHash` in EIP-1153 transient storage slot 0x8288, the claim count in
///      0x8289, the soundness profile in 0x828a and the Round-0 table Merkle root `root0` in 0x828b.
///
///      SECURITY SCOPE (thanks GitHub DikaCream, #43): this contract is a STANDALONE WHIR polynomial-commitment
///      OPENING verifier. It checks that `root0` commits to a Reed-Solomon codeword whose opening is
///      consistent with the public boundary values derived from `depsHash`; it is NOT an AIR / circuit
///      constraint verifier and does NOT prove that the committed table encodes the claims in `depsHash`.
///      A prover can commit to any table (e.g. the degree-1 codeword `yPub0 + yPub1 * x`) and pass.
///      Stateful consumers therefore MUST:
///        (1) pin the committed table, either by calling `verify8288BatchCommitted(expectedRoot0, ...)`
///            or by checking `verifiedCommitmentRoot() == expectedRoot0` (or against an AIR/circuit
///            commitment that constrains the table), AND
///        (2) require `verifiedProfileId() >= PROFILE_MCA_128`.
///      The sub-128-bit `PROFILE_M1_TOY` (~21.8 bits) is rejected on every state-writing entrypoint and
///      is only reachable through the side-effect-free `verifyWhirOpeningPure` helper.
contract LeanPcs8288Verifier {
    uint256 internal constant SLOT_DEPS_HASH = 0x8288;
    uint256 internal constant SLOT_CLAIM_COUNT = 0x8289;
    uint256 internal constant SLOT_PROFILE_ID = 0x828a;
    uint256 internal constant SLOT_ROOT0 = 0x828b;

    uint8 public constant PROFILE_M1_TOY = 0;
    uint8 public constant PROFILE_MCA_128 = 1;
    uint8 public constant PROFILE_JOHNSON_128 = 2;

    uint256 internal constant P = 2130706433; // 2^31 - 2^24 + 1 = 0x7f000001
    uint256 internal constant TWO_P = 4261412866; // 2 * P
    uint256 internal constant P5 = 0x0000000000000000000000007f0000017f0000017f0000017f0000017f000001;
    uint256 internal constant BIAS5 = 0x00000000000000000000000000ffffff00ffffff00ffffff00ffffff00ffffff;
    uint256 internal constant SIGN5 = 0x0000000000000000000000008000000080000000800000008000000080000000;
    uint256 internal constant OFF5 = 22699549518137917445; // 5 * P * P


    uint256 internal constant INV_16 = 1997537281;
    uint256 internal constant INV_ZETA_BITREV_LUT = 0x7624296544765fdc5751de1f572031df16cd01b767b1c9b100feffff00000001;

    error InvalidClaimCount();
    error InvalidProfile();
    error InvalidWhirProof();
    error UnapprovedDepsHash();
    error InvalidClaimsBlob();
    error UnapprovedCommitmentRoot();

    event BatchVerified(bytes32 indexed depsHash, uint32 indexed claimCount, uint8 profileId);
    event ClaimsIndexed(bytes32 indexed depsHash, uint32 claimCount);

    function verifiedDepsHash() external view returns (bytes32 depsHash) {
        assembly {
            depsHash := tload(SLOT_DEPS_HASH)
        }
    }

    function verifiedClaimCount() external view returns (uint256 count) {
        assembly {
            count := tload(SLOT_CLAIM_COUNT)
        }
    }

    function verifiedProfileId() external view returns (uint8 pid) {
        assembly {
            pid := tload(SLOT_PROFILE_ID)
        }
    }

    /// @notice Round-0 table Merkle root `root0` of the last successfully verified batch (slot 0x828b).
    /// @dev Consumers MUST compare this against a pinned table / circuit commitment (#43, GitHub DikaCream).
    function verifiedCommitmentRoot() external view returns (bytes32 root0) {
        assembly {
            root0 := tload(SLOT_ROOT0)
        }
    }

    /// @notice True iff `claimHash` was indexed under the current `depsHash` AND the verified batch committed
    ///         to `expectedRoot0` under a >= 128-bit profile (#43, GitHub DikaCream).
    function isClaimApprovedWithRoot(bytes32 claimHash, bytes32 expectedRoot0) external view returns (bool approved) {
        assembly {
            let depsHash := tload(SLOT_DEPS_HASH)
            if and(
                and(iszero(iszero(depsHash)), iszero(iszero(expectedRoot0))),
                and(eq(tload(SLOT_ROOT0), expectedRoot0), iszero(iszero(tload(SLOT_PROFILE_ID))))
            ) {
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                approved := iszero(iszero(tload(keccak256(0x00, 0x40))))
            }
        }
    }

    /// @notice True iff `claimHash` was indexed under the current verified `depsHash`.
    /// @dev Does NOT bind the committed table; see contract-level SECURITY SCOPE and `isClaimApprovedWithRoot`.
    function isClaimApproved(bytes32 claimHash) external view returns (bool approved) {
        assembly {
            let depsHash := tload(SLOT_DEPS_HASH)
            if iszero(iszero(depsHash)) {
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                approved := iszero(iszero(tload(keccak256(0x00, 0x40))))
            }
        }
    }

    function indexApprovedClaims(bytes calldata claimsBlob) external {
        bytes32 depsHash;
        uint256 claimCount;
        assembly {
            depsHash := tload(SLOT_DEPS_HASH)
            claimCount := tload(SLOT_CLAIM_COUNT)
        }
        if (depsHash == bytes32(0) || claimCount == 0) revert UnapprovedDepsHash();
        if (claimsBlob.length != claimCount * 96) revert InvalidClaimsBlob();
        if (keccak256(claimsBlob) != depsHash) revert InvalidClaimsBlob();

        assembly {
            let base := claimsBlob.offset
            let end := add(base, claimsBlob.length)
            let scratch := mload(0x40)
            for { let p := base } lt(p, end) { p := add(p, 96) } {
                calldatacopy(scratch, p, 96)
                let claimHash := keccak256(scratch, 96)
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                tstore(keccak256(0x00, 0x40), 1)
            }
        }
        emit ClaimsIndexed(depsHash, uint32(claimCount));
    }

    /// @notice Canonical EIP-8288 batch verification using the 128-bit MCA production profile (profileId = 1).
    function verify8288Batch(
        bytes32 depsHash,
        uint32 claimCount,
        bytes calldata whirProof
    ) external returns (bool) {
        return verify8288BatchProfile(depsHash, claimCount, PROFILE_MCA_128, whirProof);
    }

    /// @notice Verifies a leanPCS WHIR over KoalaBear^5 batch proof under a >= 128-bit soundness profile
    ///         (1 = MCA-128, 2 = Johnson-128) and caches `depsHash` / `claimCount` / `profileId` / `root0`
    ///         in transient slots `0x8288..0x828b`.
    /// @dev `profileId == PROFILE_M1_TOY` (0, ~21.81 bits) reverts with `InvalidProfile()` so a toy proof can
    ///      never populate `SLOT_DEPS_HASH` (#43 toy-profile downgrade, reported by GitHub DikaCream).
    ///      This does NOT pin the committed table; use `verify8288BatchCommitted` for that.
    function verify8288BatchProfile(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) public returns (bool) {
        if (claimCount == 0 || depsHash == bytes32(0)) revert InvalidClaimCount();
        if (profileId != PROFILE_MCA_128 && profileId != PROFILE_JOHNSON_128) revert InvalidProfile();

        bool ok = _verifyWhirCalldata(depsHash, claimCount, profileId, whirProof);
        if (!ok) revert InvalidWhirProof();

        // `_verifyWhirCalldata` reverts if `whirProof.length < 32`, so this slice is in bounds.
        bytes32 root0 = bytes32(whirProof[0:32]);
        assembly {
            tstore(SLOT_DEPS_HASH, depsHash)
            tstore(SLOT_CLAIM_COUNT, claimCount)
            tstore(SLOT_PROFILE_ID, profileId)
            tstore(SLOT_ROOT0, root0)
        }
        emit BatchVerified(depsHash, claimCount, profileId);
        return true;
    }

    /// @notice Like `verify8288BatchProfile`, but first requires the proof's Round-0 table Merkle root to equal
    ///         the caller-pinned `expectedRoot0` (#43 forged-`root0` fix, reported by GitHub DikaCream).
    function verify8288BatchCommitted(
        bytes32 expectedRoot0,
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) external returns (bool) {
        if (whirProof.length < 32 || bytes32(whirProof[0:32]) != expectedRoot0) revert UnapprovedCommitmentRoot();
        return verify8288BatchProfile(depsHash, claimCount, profileId, whirProof);
    }

    /// @notice Side-effect-free WHIR opening check under any profile, including `PROFILE_M1_TOY` (0).
    /// @dev Writes NO transient storage; exists only for testing/benchmarking the pure WHIR math (#43).
    function verifyWhirOpeningPure(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) external pure returns (bool) {
        if (claimCount == 0 || depsHash == bytes32(0)) revert InvalidClaimCount();
        if (profileId > PROFILE_JOHNSON_128) revert InvalidProfile();
        return _verifyWhirCalldata(depsHash, claimCount, profileId, whirProof);
    }

    function _verifyWhirCalldata(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) internal pure returns (bool ok) {
        assembly {
            // Fixed memory map:
            // 0x00..0x3f     : Keccak scratchpad
            // 0x80..0xff     : transcript/header scratch
            // 0x100..0x23f   : 320B raw coset leaf buffer
            // 0x240..0x43f   : 16 * 32B coset fold buffer
            // 0x440..0x6bf   : allAlphas[0..19] (20 * 32B)
            // 0x6c0..0x73f   : oodPoints[0..3] (4 * 32B)
            // 0x740..0x7bf   : gammas[0..3] (4 * 32B)
            // 0x7c0..0x8ff   : gammaPub, cdEnd, cFinal, curRoot, claim, state, yOodNext, nextRoot, yPub0, yPub1
            // 0x900..0x97f   : packed alpha (a0, a12, a012, a34)
            // 0x9a0..0xa3f   : sumUVUnpacked[0..4] (5 * 32B)
            // 0xa40..0xaff   : mu0, finalVars, powShift, q0, q1, q2
            // 0x1000..0x19ff : qIndices[0..79]
            // 0x1a00..0x23ff : shiftPts0[0..79]
            // 0x2400..0x2dff : shiftPts1[0..79]
            // 0x3800..0x41ff : activeIdx[0..79]
            // 0x4200..0x4bff : activeHash[0..79]
            // 0x4c00..0x55ff : foldedVals[0..79]
            // 0x5600..0x5dff : finalCoeffs[0..63]
            // 0x5e00..0x63ff : finalCoeffs absorb scratch
            // 0x6400..0x66ff : packed query-coordinate tables

            // The round roots are nested powers of OMEGA_22. For depth d,
            // reversing the zero-extended index at width 18 shifts its d-bit reversal by 18 - d.
            // Each digit table contributes to the same inverse and next point at every depth.
            // Constants are generated and checked by benchmarks/shared-query-coordinates/generate_coordinates.py.
            function loadCoordinateTables() {
                // Index bits 0..4.
                mstore(0x6400, 0x00000001000000016bca49997f0000001af4b31e7e010002631db1b700feffff)
                mstore(0x6420, 0x7de967536832fe4a609596d716cd01b700fb937c174e3650706bfb3267b1c9b1)
                mstore(0x6440, 0x61ca8d8008dbd69c6d68339b7624296548eb7a173a89a02542cea96c44765fdc)
                mstore(0x6460, 0x0026589c27ae21e26826e5795751de1f361b52b327dfce22443b463c572031df)
                mstore(0x6480, 0x1c76ef460a28f0316a633d5074d70fd01beb53bc6d6e568d3d2b6b781191a974)
                mstore(0x64a0, 0x0d523f92226210df7d2e34d35c9def22786ab51e63861a504ce3e4141b79e5b1)
                mstore(0x64c0, 0x7a922e805af0e6ec32985287240f191502a0e7493893800a787cec9d466c7ff7)
                mstore(0x64e0, 0x72154675433bb773654cbd663bc4488e620f38841335b668532444f46bca4999)
                // Index bits 5..9.
                mstore(0x6500, 0x0000000100000001274e1d355c4a5b9944c423b229b75a80099a432e586ff04e)
                mstore(0x6520, 0x6b62140017668b8a6e5641e03cc6248a49c8f75f654a8bad53bd0b230a9a5626)
                mstore(0x6540, 0x603b6d6527ad539b0eafb09c5b47c55d597fa0cb48d2e00748ca620a04c4aab7)
                mstore(0x6560, 0x31d7bdb93546ad0e56193ba7171639a569993eaa69af7ef426f0bba13bbe793a)
                mstore(0x6580, 0x7d084d12334d48c76a3cc536104d52696b63a5311da167897a0961db2a564a60)
                mstore(0x65a0, 0x70313953540363e728405c4e2542797c2cdca4797d598a03524b62813b59316c)
                mstore(0x65c0, 0x017f501a54d783362fe3e5cb02661eac3291b30f3f9e4a463e5e371e09021509)
                mstore(0x65e0, 0x58f1ed200b4d1763652bab9139cac4e847f91cc01ed33131460e54053f7850c6)
                // Index bits 10..13.
                mstore(0x6600, 0x000000010000000161765dd47744959c54fea03d768fc6fa16f6d908437ce0a4)
                mstore(0x6620, 0x5a0e07e1303964b2761522281e933074293d9d173f56e3af5c0b51b97e77ea69)
                mstore(0x6640, 0x7c478de53e687d4d1afbcc403b725f622ec567d22cb3f80a7018a1b345b5bd2e)
                mstore(0x6660, 0x392ac9a8300ba3ce0d41fee56107e94c5ca8bb973446e3ab1a5f6ee104092893)
                // Index bits 14..17.
                mstore(0x6680, 0x00000001000000015cdfb3c645a60e6161c3ac6b6e2f4d7a679caea74cd7bb26)
                mstore(0x66a0, 0x70ba6fa8163bd499052cf0c8665070511022606757421f5d4deb13d275386aad)
                mstore(0x66c0, 0x447eb51e6c4a8a4576af1a2b6428b7e34ac5aca165d3aa2e4728f9d1247e1bfa)
                mstore(0x66e0, 0x2caea2e258ff6e9024270acd6566002c202e7bea71352c4c05e5bc4c37c43dd9)
            }

            // Each entry packs its inverse in the high 32 bits and its next point in the low 32 bits.
            function coordinates(index) -> inv, nextPt {
                let lane0 := shr(192, mload(add(0x6400, shl(3, and(index, 0x1f)))))
                let lane1 := shr(192, mload(add(0x6500, shl(3, and(shr(5, index), 0x1f)))))
                let lane2 := shr(192, mload(add(0x6600, shl(3, and(shr(10, index), 0xf)))))
                let lane3 := shr(192, mload(add(0x6680, shl(3, shr(14, index)))))
                inv := mulmod(shr(32, lane0), shr(32, lane1), P)
                inv := mulmod(inv, shr(32, lane2), P)
                inv := mulmod(inv, shr(32, lane3), P)
                nextPt := mulmod(and(lane0, 0xffffffff), and(lane1, 0xffffffff), P)
                nextPt := mulmod(nextPt, and(lane2, 0xffffffff), P)
                nextPt := mulmod(nextPt, and(lane3, 0xffffffff), P)
            }

            function fp5Add(a, b) -> r {
                let s := add(a, b)
                let borrow := shr(31, and(add(s, BIAS5), SIGN5))
                r := sub(s, mul(borrow, P))
            }

            function fp5Sub(a, b) -> r {
                let s := sub(add(a, P5), b)
                let borrow := shr(31, and(add(s, BIAS5), SIGN5))
                r := sub(s, mul(borrow, P))
            }

            function fp5Scale(a, s) -> r {
                let r0 := mulmod(and(a, 0xffffffff), s, P)
                let r1 := mulmod(and(shr(32, a), 0xffffffff), s, P)
                let r2 := mulmod(and(shr(64, a), 0xffffffff), s, P)
                let r3 := mulmod(and(shr(96, a), 0xffffffff), s, P)
                let r4 := mulmod(shr(128, a), s, P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            // Prior art: gqzy1, pq-evm-blueprints PR #21 (five-MUL Kronecker packing).
            // This schedule shares the middle cross-products. Each stored 64-bit lane
            // contains at most four products of canonical field limbs.
            function fp5Mul(a, b) -> r {
                let m := 0xffffffff
                let alo := and(a, m)
                let a01 := or(alo, shl(32, and(a, 0xffffffff00000000)))
                let ah := shr(64, a)
                let a2 := and(ah, m)
                let a12 := or(and(shr(32, a), m), shl(64, a2))
                let a012 := or(a01, shl(128, a2))
                let a34 := or(and(shr(32, ah), m), shl(64, shr(64, ah)))
                let bh := shr(64, b)
                let b012 := or(or(and(b, m), shl(32, and(b, 0xffffffff00000000))), shl(128, and(bh, m)))
                let b34 := or(and(shr(32, bh), m), shl(64, shr(64, bh)))
                let M0 := mul(alo, b012)
                let M1 := mul(a12, b012)
                let T := add(mul(a34, b012), mul(a012, b34))
                let M4 := mul(a34, b34)
                let L := add(add(M0, shl(64, M1)), shl(192, T))
                let H := add(shr(128, T), shl(64, M4))
                let m6 := 0xffffffffffffffff
                // Degree four has five products, so add its two parts outside the packed words.
                let c4 := add(shr(192, M1), and(shr(64, T), m6))
                let c5 := and(H, m6)
                let c6 := and(shr(64, H), m6)
                let c7 := and(shr(128, H), m6)
                let c8 := shr(192, H)
                let r0 := mod(sub(add(OFF5, add(and(L, m6), c5)), c8), P)
                let r1 := mod(add(and(shr(64, L), m6), c6), P)
                let r2 := mod(add(sub(add(OFF5, and(shr(128, L), m6)), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, shr(192, L)), c6), c8), P)
                let r4 := mod(sub(add(OFF5, c4), c7), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            // Fold using the same convolution, with packed alpha reused for each pair.
            function foldButterfly(u, v, yInv) -> r {
                let m := 0xffffffff
                let s := add(u, v)
                let t012 := 0
                let t34 := 0
                {
                    let d0 := mulmod(sub(add(and(u, m), P), and(v, m)), yInv, P)
                    let t0 := mod(sub(add(d0, TWO_P), and(s, m)), P)
                    let d1 := mulmod(sub(add(and(shr(32, u), m), P), and(shr(32, v), m)), yInv, P)
                    let t1 := mod(sub(add(d1, TWO_P), and(shr(32, s), m)), P)
                    let d2 := mulmod(sub(add(and(shr(64, u), m), P), and(shr(64, v), m)), yInv, P)
                    let t2 := mod(sub(add(d2, TWO_P), and(shr(64, s), m)), P)
                    let d3 := mulmod(sub(add(and(shr(96, u), m), P), and(shr(96, v), m)), yInv, P)
                    let t3 := mod(sub(add(d3, TWO_P), and(shr(96, s), m)), P)
                    let d4 := mulmod(sub(add(shr(128, u), P), shr(128, v)), yInv, P)
                    let t4 := mod(sub(add(d4, TWO_P), shr(128, s)), P)
                    t012 := or(t0, or(shl(64, t1), shl(128, t2)))
                    t34 := or(t3, shl(64, t4))
                }
                let A34 := mload(0x960)
                let M0 := mul(mload(0x900), t012)
                let M1 := mul(mload(0x920), t012)
                let T := add(mul(A34, t012), mul(mload(0x940), t34))
                let M4 := mul(A34, t34)
                let L := add(add(M0, shl(64, M1)), shl(192, T))
                let H := add(shr(128, T), shl(64, M4))
                let m6 := 0xffffffffffffffff
                let c4 := add(shr(192, M1), and(shr(64, T), m6))
                let c5 := and(H, m6)
                let c6 := and(shr(64, H), m6)
                let c7 := and(shr(128, H), m6)
                let c8 := shr(192, H)
                let r0 := mod(sub(add(OFF5, add(and(s, m), add(and(L, m6), c5))), c8), P)
                let r1 := mod(add(and(shr(32, s), m), add(and(shr(64, L), m6), c6)), P)
                let r2 := mod(add(sub(add(OFF5, add(and(shr(64, s), m), and(shr(128, L), m6))), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, add(and(shr(96, s), m), shr(192, L))), c6), c8), P)
                let r4 := mod(sub(add(OFF5, add(shr(128, s), c4)), c7), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            function sampleFp5(h) -> w {
                let m50 := 0x3ffffffffffff
                let l0 := mod(and(h, m50), P)
                let l1 := mod(and(shr(50, h), m50), P)
                let l2 := mod(and(shr(100, h), m50), P)
                let l3 := mod(and(shr(150, h), m50), P)
                let l4 := mod(and(shr(200, h), m50), P)
                w := or(l0, or(shl(32, l1), or(shl(64, l2), or(shl(96, l3), shl(128, l4)))))
            }

            function readFp5(ptr, endPtr) -> w, nextPtr, good {
                nextPtr := add(ptr, 20)
                if gt(nextPtr, endPtr) { leave }
                w := shr(96, calldataload(ptr))
                if or(and(w, SIGN5), and(add(w, BIAS5), SIGN5)) { leave }
                good := 1
            }

            function squeezeFp5(st) -> w, nextSt {
                mstore(0x00, st)
                mstore8(0x20, 0x01)
                let h := keccak256(0x00, 33)
                mstore8(0x20, 0x00)
                nextSt := keccak256(0x00, 33)
                w := sampleFp5(h)
            }

            function squeezeIndices(st, count, mask) -> nextSt {
                nextSt := st
                let found := 0
                for {} lt(found, count) {} {
                    mstore(0x00, nextSt)
                    mstore8(0x20, 0x02)
                    let h := keccak256(0x00, 33)
                    mstore8(0x20, 0x00)
                    nextSt := keccak256(0x00, 33)
                    for { let slot := 0 } and(lt(slot, 16), lt(found, count)) { slot := add(slot, 1) } {
                        let cand := and(shr(mul(slot, 16), h), mask)
                        let dup := 0
                        for { let k := 0 } lt(k, found) { k := add(k, 1) } {
                            if eq(mload(add(0x1000, shl(5, k))), cand) {
                                dup := 1
                                break
                            }
                        }
                        if iszero(dup) {
                            mstore(add(0x1000, shl(5, found)), cand)
                            found := add(found, 1)
                        }
                    }
                }
            }

            function verifyMultiproof(root, depth, numQ, ptr, endPtr) -> nextPtr, good {
                // Sort (activeIdx at 0x3800, activeHash at 0x4200)
                for { let i := 1 } lt(i, numQ) { i := add(i, 1) } {
                    let keyIdx := mload(add(0x3800, shl(5, i)))
                    let keyHash := mload(add(0x4200, shl(5, i)))
                    let j := i
                    for {} gt(j, 0) {} {
                        let prevIdx := mload(add(0x3800, shl(5, sub(j, 1))))
                        if iszero(gt(prevIdx, keyIdx)) { break }
                        mstore(add(0x3800, shl(5, j)), prevIdx)
                        mstore(add(0x4200, shl(5, j)), mload(add(0x4200, shl(5, sub(j, 1)))))
                        j := sub(j, 1)
                    }
                    mstore(add(0x3800, shl(5, j)), keyIdx)
                    mstore(add(0x4200, shl(5, j)), keyHash)
                }

                if gt(add(ptr, 2), endPtr) { leave }
                let numSib := shr(240, calldataload(ptr))
                let sibPtr := add(ptr, 2)
                let sibEnd := add(sibPtr, shl(5, numSib))
                if gt(sibEnd, endPtr) { leave }

                let activeLen := numQ
                for { let d := 0 } lt(d, depth) { d := add(d, 1) } {
                    let outLen := 0
                    let i := 0
                    for {} lt(i, activeLen) {} {
                        let idx := mload(add(0x3800, shl(5, i)))
                        let h := mload(add(0x4200, shl(5, i)))
                        let parent := shr(1, idx)
                        let hasSib := 0
                        if lt(add(i, 1), activeLen) {
                            let nextIdx := mload(add(0x3800, shl(5, add(i, 1))))
                            if eq(shr(1, nextIdx), parent) {
                                hasSib := 1
                                mstore(0x00, h)
                                mstore(0x20, mload(add(0x4200, shl(5, add(i, 1)))))
                                mstore(add(0x3800, shl(5, outLen)), parent)
                                mstore(add(0x4200, shl(5, outLen)), keccak256(0x00, 0x40))
                                outLen := add(outLen, 1)
                                i := add(i, 2)
                            }
                        }
                        if iszero(hasSib) {
                            if iszero(lt(sibPtr, sibEnd)) { leave }
                            let sib := calldataload(sibPtr)
                            sibPtr := add(sibPtr, 32)
                            switch and(idx, 1)
                            case 0 {
                                mstore(0x00, h)
                                mstore(0x20, sib)
                            }
                            default {
                                mstore(0x00, sib)
                                mstore(0x20, h)
                            }
                            mstore(add(0x3800, shl(5, outLen)), parent)
                            mstore(add(0x4200, shl(5, outLen)), keccak256(0x00, 0x40))
                            outLen := add(outLen, 1)
                            i := add(i, 1)
                        }
                    }
                    activeLen := outLen
                }

                if or(iszero(eq(sibPtr, sibEnd)), iszero(eq(activeLen, 1))) { leave }
                if or(iszero(eq(mload(0x3800), 0)), iszero(eq(mload(0x4200), root))) { leave }
                nextPtr := sibEnd
                good := 1
            }

            function foldCoset4(qIdx, alphaBaseMem) -> foldedVal, nextPt {
                let invX
                invX, nextPt := coordinates(qIdx)

                for { let s := 0 } lt(s, 4) { s := add(s, 1) } {
                    let pairs := shl(sub(3, s), 1)
                    let alpha := mload(add(alphaBaseMem, shl(5, s)))
                    let a0 := and(alpha, 0xffffffff)
                    let a01 := or(a0, shl(32, and(alpha, 0xffffffff00000000)))
                    let ahi := shr(64, alpha)
                    let a2 := and(ahi, 0xffffffff)
                    let a4 := shr(64, ahi)
                    mstore(0x900, a0)
                    mstore(0x920, or(and(shr(32, alpha), 0xffffffff), shl(64, a2)))
                    mstore(0x940, or(a01, shl(128, a2)))
                    mstore(0x960, or(and(shr(32, ahi), 0xffffffff), shl(64, a4)))

                    for { let j := 0 } lt(j, pairs) { j := add(j, 1) } {
                        let u := mload(add(0x240, shl(6, j)))
                        let v := mload(add(0x260, shl(6, j)))
                        let iz := and(shr(shl(5, j), INV_ZETA_BITREV_LUT), 0xffffffff)
                        let yInv := mulmod(invX, iz, P)
                        mstore(add(0x240, shl(5, j)), foldButterfly(u, v, yInv))
                    }
                    invX := mulmod(invX, invX, P)
                }
                foldedVal := fp5Scale(mload(0x240), INV_16)
            }

            function evalPowKernel(alphaStartMem, count, z) -> acc {
                acc := 1
                let zPow := z
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let a := mload(add(alphaStartMem, shl(5, i)))
                    let factor := fp5Add(1, fp5Mul(a, fp5Sub(zPow, 1)))
                    switch i
                    case 0 { acc := factor }
                    default { acc := fp5Mul(acc, factor) }
                    if lt(add(i, 1), count) {
                        zPow := fp5Mul(zPow, zPow)
                    }
                }
            }

            function evalPowKernelBase(alphaStartMem, count, zBase) -> acc {
                acc := 1
                let zPow := mod(zBase, P)
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let a := mload(add(alphaStartMem, shl(5, i)))
                    let zMinus1 := addmod(zPow, sub(P, 1), P)
                    let r0 := addmod(mulmod(and(a, 0xffffffff), zMinus1, P), 1, P)
                    let r1 := mulmod(and(shr(32, a), 0xffffffff), zMinus1, P)
                    let r2 := mulmod(and(shr(64, a), 0xffffffff), zMinus1, P)
                    let r3 := mulmod(and(shr(96, a), 0xffffffff), zMinus1, P)
                    let r4 := mulmod(shr(128, a), zMinus1, P)
                    let factor := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
                    switch i
                    case 0 { acc := factor }
                    default { acc := fp5Mul(acc, factor) }
                    if lt(add(i, 1), count) {
                        zPow := mulmod(zPow, zPow, P)
                    }
                }
            }

            function evalFinalPolyBase(coeffsMem, count, zBase) -> acc {
                let idx := sub(count, 1)
                acc := mload(add(coeffsMem, shl(5, idx)))
                let z := mod(zBase, P)
                for {} gt(idx, 0) {} {
                    idx := sub(idx, 1)
                    acc := fp5Add(fp5Scale(acc, z), mload(add(coeffsMem, shl(5, idx))))
                }
            }

            function fail(code) {
                mstore(0x00, shl(224, code))
                revert(0x00, 4)
            }

            // ====== Profile Setup ======
            switch profileId
            case 0 {
                // M1_TOY: mu0=12, finalVars=0, pow=16, q=[4,3,2]
                mstore(0xa40, 12)
                mstore(0xa60, 0)
                mstore(0xa80, 240)
                mstore(0xaa0, 4)
                mstore(0xac0, 3)
                mstore(0xae0, 2)
            }
            case 1 {
                // MCA_128: mu0=18, finalVars=6, pow=22, q=[36,27,22]
                mstore(0xa40, 18)
                mstore(0xa60, 6)
                mstore(0xa80, 234)
                mstore(0xaa0, 36)
                mstore(0xac0, 27)
                mstore(0xae0, 22)
            }
            default {
                // JOHNSON_128 (profileId == 2): mu0=18, finalVars=6, pow=22, q=[56,45,37]
                mstore(0xa40, 18)
                mstore(0xa60, 6)
                mstore(0xa80, 234)
                mstore(0xaa0, 56)
                mstore(0xac0, 45)
                mstore(0xae0, 37)
            }

            // ====== Main Verification Entry ======
            let cdPtr := whirProof.offset
            mstore(0x7e0, add(cdPtr, whirProof.length)) // cdEnd

            // 1. Public boundaries yPub0, yPub1
            mstore(0x80, 0x383238382d707562300000000000000000000000000000000000000000000000)
            mstore(add(0x80, 9), depsHash)
            mstore(add(0x80, 41), shl(224, claimCount))
            mstore(0x8c0, sampleFp5(keccak256(0x80, 45))) // yPub0

            mstore8(add(0x80, 8), 0x31)
            mstore(0x8e0, sampleFp5(keccak256(0x80, 45))) // yPub1

            // 2. Init Transcript ("leanPCS-WHIR-KoalaBear5-v2" || uint8(profileId) || depsHash || uint32BE(claimCount))
            mstore(0x80, 0x6c65616e5043532d574849522d4b6f616c6142656172352d7632000000000000)
            mstore8(add(0x80, 26), profileId)
            mstore(add(0x80, 27), depsHash)
            mstore(add(0x80, 59), shl(224, claimCount))
            {
                let st := keccak256(0x80, 63)
                let gPub
                gPub, st := squeezeFp5(st)
                mstore(0x7c0, gPub)

                // 3. Read root_0 + OOD_0
                if gt(add(cdPtr, 32), mload(0x7e0)) { fail(0x82880001) }
                let root0 := calldataload(cdPtr)
                cdPtr := add(cdPtr, 32)
                mstore(0x820, root0)
                mstore(0x00, st)
                mstore(0x20, root0)
                st := keccak256(0x00, 64)

                let zOod0
                zOod0, st := squeezeFp5(st)
                mstore(0x6c0, zOod0)

                let gamma0
                gamma0, st := squeezeFp5(st)
                mstore(0x740, gamma0)

                let yOod0, p1, g0 := readFp5(cdPtr, mload(0x7e0))
                if iszero(g0) { fail(0x82880002) }
                cdPtr := p1
                mstore(0x00, st)
                mstore(0x20, shl(96, yOod0))
                st := keccak256(0x00, 52)
                mstore(0x860, st)

                let clm := fp5Add(
                    fp5Add(mload(0x8c0), fp5Mul(gPub, mload(0x8e0))),
                    fp5Mul(gamma0, yOod0)
                )
                mstore(0x840, clm)
            }

            // 4. Three folding rounds (r = 0, 1, 2)
            for { let r := 0 } lt(r, 3) { r := add(r, 1) } {
                let alphaBase := add(0x440, shl(7, r)) // r * 4 * 32
                for { let s := 0 } lt(s, 4) { s := add(s, 1) } {
                    let cdEnd := mload(0x7e0)
                    let c0, pc0, ok0 := readFp5(cdPtr, cdEnd)
                    if iszero(ok0) { fail(0x82880003) }
                    let c1, pc1, ok1 := readFp5(pc0, cdEnd)
                    if iszero(ok1) { fail(0x82880004) }
                    let c2, pc2, ok2 := readFp5(pc1, cdEnd)
                    if iszero(ok2) { fail(0x82880005) }
                    cdPtr := pc2

                    let lhs := fp5Add(fp5Add(c0, c0), fp5Add(c1, c2))
                    if iszero(eq(lhs, mload(0x840))) { fail(0x82880006) }

                    let st := mload(0x860)
                    mstore(0x80, st)
                    mstore(add(0x80, 32), shl(96, c0))
                    mstore(add(0x80, 52), shl(96, c1))
                    mstore(add(0x80, 72), shl(96, c2))
                    st := keccak256(0x80, 92)

                    let alpha
                    alpha, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(alphaBase, shl(5, s)), alpha)
                    mstore(0x840, fp5Add(c0, fp5Mul(alpha, fp5Add(c1, fp5Mul(alpha, c2)))))
                }

                if lt(r, 2) {
                    let cdEnd := mload(0x7e0)
                    if gt(add(cdPtr, 32), cdEnd) { fail(0x82880007) }
                    let nxtRoot := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 32)
                    mstore(0x8a0, nxtRoot)

                    let st := mload(0x860)
                    mstore(0x00, st)
                    mstore(0x20, nxtRoot)
                    st := keccak256(0x00, 64)

                    let zOodNext
                    zOodNext, st := squeezeFp5(st)
                    mstore(add(0x6c0, shl(5, add(r, 1))), zOodNext)

                    let yOodNext, pn, okn := readFp5(cdPtr, cdEnd)
                    if iszero(okn) { fail(0x82880008) }
                    cdPtr := pn
                    mstore(0x880, yOodNext)
                    mstore(0x00, st)
                    mstore(0x20, shl(96, yOodNext))
                    mstore(0x860, keccak256(0x00, 52))
                }
                if eq(r, 2) {
                    let numFinal := shl(mload(0xa60), 1) // 1 or 64
                    let byteLen := mul(numFinal, 20)
                    let cdEnd := mload(0x7e0)
                    if gt(add(cdPtr, byteLen), cdEnd) { fail(0x82880009) }
                    mstore(0x5e00, mload(0x860))
                    calldatacopy(0x5e20, cdPtr, byteLen)
                    mstore(0x860, keccak256(0x5e00, add(32, byteLen)))
                    for { let i := 0 } lt(i, numFinal) { i := add(i, 1) } {
                        let w := shr(96, mload(add(0x5e20, mul(i, 20))))
                        if or(and(w, SIGN5), and(add(w, BIAS5), SIGN5)) { fail(0x82880009) }
                        mstore(add(0x5600, shl(5, i)), w)
                    }
                    cdPtr := add(cdPtr, byteLen)
                }

                // PoW check
                {
                    if gt(add(cdPtr, 8), mload(0x7e0)) { fail(0x8288000a) }
                    let powWord := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 8)
                    mstore(0x00, mload(0x860))
                    mstore(0x20, powWord)
                    let st := keccak256(0x00, 40)
                    if shr(mload(0xa80), st) { fail(0x8288000b) }
                    mstore(0x860, st)
                }

                // Round parameters
                let numQ := mload(add(0xaa0, shl(5, r)))
                let depth := 11
                switch profileId
                case 0 {
                    if eq(r, 1) { depth := 7 }
                    if eq(r, 2) { depth := 3 }
                }
                case 1 {
                    if eq(r, 0) { depth := 17 }
                    if eq(r, 1) { depth := 14 }
                    if eq(r, 2) { depth := 11 }
                }
                default {
                    if eq(r, 0) { depth := 18 }
                    if eq(r, 1) { depth := 15 }
                    if eq(r, 2) { depth := 12 }
                }
                let cosetMask := sub(shl(depth, 1), 1)

                mstore(0x860, squeezeIndices(mload(0x860), numQ, cosetMask))

                if iszero(r) { loadCoordinateTables() }

                // Read leaves, hash leaves, fold cosets
                for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                    let qIdx := mload(add(0x1000, shl(5, q)))
                    let cdEnd := mload(0x7e0)
                    if gt(add(cdPtr, 320), cdEnd) { fail(0x8288000c) }
                    calldatacopy(0x100, cdPtr, 320)
                    let leafHash := keccak256(0x100, 320)
                    mstore(add(0x3800, shl(5, q)), qIdx)
                    mstore(add(0x4200, shl(5, q)), leafHash)

                    for { let m := 0 } lt(m, 16) { m := add(m, 1) } {
                        let w := shr(96, mload(add(0x100, mul(m, 20))))
                        if or(and(w, SIGN5), and(add(w, BIAS5), SIGN5)) { fail(0x8288000d) }
                        mstore(add(0x240, shl(5, m)), w)
                    }
                    cdPtr := add(cdPtr, 320)
                    let fv, npt := foldCoset4(qIdx, alphaBase)
                    mstore(add(0x4c00, shl(5, q)), fv)
                    if eq(r, 0) { mstore(add(0x1a00, shl(5, q)), npt) }
                    if eq(r, 1) { mstore(add(0x2400, shl(5, q)), npt) }
                    if eq(r, 2) { mstore(add(0x2e00, shl(5, q)), npt) }
                }

                let pNext, okMp := verifyMultiproof(mload(0x820), depth, numQ, cdPtr, mload(0x7e0))
                if iszero(okMp) { fail(0x8288000e) }
                cdPtr := pNext

                if lt(r, 2) {
                    let gammaNext
                    let st := mload(0x860)
                    gammaNext, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(0x740, shl(5, add(r, 1))), gammaNext)
                    let clm := fp5Add(mload(0x840), fp5Mul(gammaNext, mload(0x880)))
                    let gPow := fp5Mul(gammaNext, gammaNext)
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        clm := fp5Add(clm, fp5Mul(gPow, mload(add(0x4c00, shl(5, q)))))
                        gPow := fp5Mul(gPow, gammaNext)
                    }
                    mstore(0x840, clm)
                    mstore(0x820, mload(0x8a0))
                }
                if eq(r, 2) {
                    let fVars := mload(0xa60)
                    switch fVars
                    case 0 {
                        let cf := mload(0x5600)
                        for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                            if iszero(eq(mload(add(0x4c00, shl(5, q))), cf)) { fail(0x8288000f) }
                        }
                    }
                    default {
                        let numFinal := shl(fVars, 1)
                        for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                            let expected := evalFinalPolyBase(0x5600, numFinal, mload(add(0x2e00, shl(5, q))))
                            if iszero(eq(mload(add(0x4c00, shl(5, q))), expected)) { fail(0x8288000f) }
                        }
                    }
                }
            }

            // 5. Final sumcheck steps if finalVars > 0
            let fVars := mload(0xa60)
            if gt(fVars, 0) {
                let alphaFinalBase := add(0x440, 384) // 12 * 32
                for { let s := 0 } lt(s, fVars) { s := add(s, 1) } {
                    let cdEnd := mload(0x7e0)
                    let c0, pc0, ok0 := readFp5(cdPtr, cdEnd)
                    if iszero(ok0) { fail(0x82880011) }
                    let c1, pc1, ok1 := readFp5(pc0, cdEnd)
                    if iszero(ok1) { fail(0x82880012) }
                    let c2, pc2, ok2 := readFp5(pc1, cdEnd)
                    if iszero(ok2) { fail(0x82880013) }
                    cdPtr := pc2

                    let lhs := fp5Add(fp5Add(c0, c0), fp5Add(c1, c2))
                    if iszero(eq(lhs, mload(0x840))) { fail(0x82880014) }

                    let st := mload(0x860)
                    mstore(0x80, st)
                    mstore(add(0x80, 32), shl(96, c0))
                    mstore(add(0x80, 52), shl(96, c1))
                    mstore(add(0x80, 72), shl(96, c2))
                    st := keccak256(0x80, 92)

                    let alpha
                    alpha, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(alphaFinalBase, shl(5, s)), alpha)
                    mstore(0x840, fp5Add(c0, fp5Mul(alpha, fp5Add(c1, fp5Mul(alpha, c2)))))
                }

                // Fold finalCoeffs in-place at alpha[12..17]
                let half := shl(fVars, 1)
                for { let s := 0 } lt(s, fVars) { s := add(s, 1) } {
                    half := shr(1, half)
                    let a := mload(add(alphaFinalBase, shl(5, s)))
                    for { let m := 0 } lt(m, half) { m := add(m, 1) } {
                        let f0 := mload(add(0x5600, shl(6, m)))
                        let f1 := mload(add(0x5600, add(shl(6, m), 32)))
                        mstore(add(0x5600, shl(5, m)), fp5Add(f0, fp5Mul(a, fp5Sub(f1, f0))))
                    }
                }
            }
            mstore(0x800, mload(0x5600)) // cFinal

            if iszero(eq(cdPtr, mload(0x7e0))) { fail(0x82880010) }

            // 6. Final W_total(allAlphas)
            let mu := mload(0xa40)
            let wTotal := fp5Add(1, fp5Mul(mload(0x440), fp5Sub(mload(0x7c0), 1)))
            for { let i := 1 } lt(i, mu) { i := add(i, 1) } {
                wTotal := fp5Mul(wTotal, fp5Sub(1, mload(add(0x440, shl(5, i)))))
            }

            // OOD0
            wTotal := fp5Add(wTotal, fp5Mul(mload(0x740), evalPowKernel(0x440, mu, mload(0x6c0))))

            // Round 0->1 OOD1 + q0 shifts
            let mu1 := sub(mu, 4)
            let q0 := mload(0xaa0)
            let g1 := mload(0x760)
            wTotal := fp5Add(wTotal, fp5Mul(g1, evalPowKernel(0x4c0, mu1, mload(0x6e0))))
            let gp1 := fp5Mul(g1, g1)
            for { let q := 0 } lt(q, q0) { q := add(q, 1) } {
                wTotal := fp5Add(wTotal, fp5Mul(gp1, evalPowKernelBase(0x4c0, mu1, mload(add(0x1a00, shl(5, q))))))
                gp1 := fp5Mul(gp1, g1)
            }

            // Round 1->2 OOD2 + q1 shifts
            let mu2 := sub(mu, 8)
            let q1 := mload(0xac0)
            let g2 := mload(0x780)
            wTotal := fp5Add(wTotal, fp5Mul(g2, evalPowKernel(0x540, mu2, mload(0x700))))
            let gp2 := fp5Mul(g2, g2)
            for { let q := 0 } lt(q, q1) { q := add(q, 1) } {
                wTotal := fp5Add(wTotal, fp5Mul(gp2, evalPowKernelBase(0x540, mu2, mload(add(0x2400, shl(5, q))))))
                gp2 := fp5Mul(gp2, g2)
            }

            ok := eq(mload(0x840), fp5Mul(mload(0x800), wTotal))
        }
    }
}
