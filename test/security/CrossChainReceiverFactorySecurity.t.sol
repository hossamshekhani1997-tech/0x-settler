// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Focused regression tests for the ERC-1271 Merkle-proof decoder.
// Reuse the repository's deterministic deployment fixture.
import {CrossChainReceiverFactoryTest} from "../unit/CrossChainReceiverFactory.t.sol";
import {ICrossChainReceiverFactory} from "src/interfaces/ICrossChainReceiverFactory.sol";
import {IMultiCall} from "src/multicall/MultiCallContext.sol";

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

    function testRejectsTruncatedMerkleSignature() public {
        bytes32 action = keccak256(abi.encode("truncated-signature"));
        (ICrossChainReceiverFactory proxy,) = _deployProxy(action);

        // The Merkle signature format requires at least the ABI head for
        // (address owner, bytes32[] proof). A short payload must not validate.
        bytes memory truncated = hex"1234567890abcdef";
        assertEq(
            proxy.isValidSignature(action, truncated),
            bytes4(0xffffffff),
            "truncated signature must be rejected"
        );
    }

    function testRejectsMerkleSignatureWithOutOfRangeProofOffset() public {
        bytes32 action = keccak256(abi.encode("bad-proof-offset"));
        (ICrossChainReceiverFactory proxy, address owner) = _deployProxy(action);

        // A valid owner word followed by an offset beyond the supplied calldata.
        bytes memory malformed = abi.encodePacked(bytes32(uint256(uint160(owner))), uint256(type(uint256).max));
        // The current decoder reverts on this malformed offset; a revert is
        // an acceptable rejection and must not be mistaken for a valid signature.
        vm.expectRevert();
        proxy.isValidSignature(action, malformed);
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

    function testRejectsUnsignedMetaTxAfterOwnershipRenounced() public {
        uint256 ownerKey = uint256(keccak256(abi.encode("renounce-owner")));
        bytes32 action = keccak256(abi.encode("renounced-owner"));
        (ICrossChainReceiverFactory proxy, address owner) = _deployProxy(action, ownerKey);

        vm.prank(owner);
        (bool renounced,) = address(proxy).call(abi.encodeWithSignature("renounceOwnership()"));
        assertTrue(renounced, "owner renounce should succeed");
        assertEq(proxy.owner(), address(0), "ownership should be renounced");

        address attacker = address(0xBEEF);
        vm.deal(address(proxy), 1 ether);

        IMultiCall.Call[] memory calls = new IMultiCall.Call[](1);
        calls[0].target = payable(attacker);
        calls[0].value = 1 ether;
        calls[0].revertPolicy = IMultiCall.RevertPolicy.REVERT;

        // An invalid zeroed signature recovers address(0). It must not be
        // accepted as authorization after the owner has been renounced.
        bytes memory invalidSignature = new bytes(64);
        vm.expectRevert();
        proxy.metaTx(calls, 0, 0, block.timestamp + 1 days, invalidSignature);

        assertEq(attacker.balance, 0, "unsigned metaTx must not transfer proxy funds");
    }
}
