// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Focused regression tests for the ERC-1271 Merkle-proof decoder.
// Reuse the repository's deterministic deployment fixture.
import {CrossChainReceiverFactoryTest} from "../unit/CrossChainReceiverFactory.t.sol";
import {ICrossChainReceiverFactory} from "src/interfaces/ICrossChainReceiverFactory.sol";

contract CrossChainReceiverFactorySecurityTest is CrossChainReceiverFactoryTest {
    function testRejectsMerkleProofWithNonZeroOwnerPadding() public {
        bytes32 action = keccak256(abi.encode("padding-check"));
        (ICrossChainReceiverFactory proxy, address owner) = _deployProxy(action);

        // Address word has deliberately non-zero upper 96-bit padding.
        bytes32 paddedOwner = bytes32(uint256(uint160(owner)) | (uint256(1) << 200));
        bytes memory malformedSignature = abi.encodePacked(paddedOwner, uint256(64), uint256(0));

        assertEq(
            proxy.isValidSignature(action, malformedSignature),
            bytes4(0xffffffff),
            "non-zero owner padding must be rejected"
        );
    }

    function testRejectsEmptyProofForDifferentLeaf() public {
        bytes32 authorizedAction = keccak256(abi.encode("authorized-action"));
        bytes32 unauthorizedAction = keccak256(abi.encode("different-action"));
        (ICrossChainReceiverFactory proxy, address owner) = _deployProxy(authorizedAction);

        bytes memory emptyProof = abi.encode(owner, new bytes32[](0));
        assertEq(
            proxy.isValidSignature(unauthorizedAction, emptyProof),
            bytes4(0xffffffff),
            "proof for a different leaf must be rejected"
        );
    }
}
