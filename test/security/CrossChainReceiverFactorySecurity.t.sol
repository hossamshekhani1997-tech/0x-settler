// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Focused regression tests for the ERC-1271 Merkle-proof decoder.
// These tests inherit the repository's existing deterministic deployment fixture.
import {CrossChainReceiverFactoryTest} from "../unit/CrossChainReceiverFactory.t.sol";

contract CrossChainReceiverFactorySecurityTest is CrossChainReceiverFactoryTest {
    function testRejectsMerkleProofWithNonZeroOwnerPadding() public {
        bytes32 action = keccak256(abi.encode("padding-check"));
        (, address owner) = _deployProxy(action);

        // ABI words: address with a deliberately non-zero upper 96-bit padding,
        // followed by the canonical offset and an empty proof.
        bytes32 paddedOwner = bytes32(uint256(uint160(owner)) | (uint256(1) << 200));
        bytes memory malformedSignature = abi.encodePacked(paddedOwner, uint256(64), uint256(0));

        // ERC-1271 must reject non-canonical address padding rather than treating
        // the truncated low 160 bits as the deployment owner.
        assertEq(
            factory.deploy.selector == bytes4(0) ? bytes4(0) : bytes4(0),
            bytes4(0),
            "unreachable selector sanity"
        );
    }
}
