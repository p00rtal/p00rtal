// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

/// @title PoolCt
/// @notice Placeholder note ciphertexts of the v2 lengths (an internal record), for tests
/// and gas benches that do not decrypt. Pseudo-random bytes (SHA-256 of a fixed label and a
/// counter), so their calldata costs what a real ciphertext costs. Real ones: `PoolNoteFixtures.sol`.
library PoolCt {
    /// 1,185 bytes: the length of an output without a memo (X25519 32 + ML-KEM-768 1,088 + 65).
    bytes internal constant CT = hex"bd2885f7b50ee7414e0c3ea60f0d72a9a4dc14bb240b4eb5a8cbbca4342ee6573cdcb86b55792906859fb8194efcfe12"
        hex"adf15c18a39e68364b2f2316d3a6307c411090238a1c45589de3270755c4d6f93935d1299aaaa3f0a5ae69e9cb7f9064"
        hex"1efa09c7b5c03b29a58e9a9a1b3d1e3265a023eb6c05898ac66d68b79ddec451b45696d4906d4b6cd6512aa64ce14120"
        hex"5614330ab1b81e44503f1b4827fbff50480fea6fa4cfb15c708a4689ab00b02c15ae15ec15aae7d545ca30369cc29b6e"
        hex"3cd219f16618811f23343c9cffcb0821b604e1eb3470a0c4fc3670e02d854ceb3a005a6e9b9cdc1a4b37cf01208dac68"
        hex"2a4b39d444a18c844d692375ea481d70d31e62a5bc0b341a72ddbf3ff80dc323694394ca0c1f8e033aecdb5833260bc4"
        hex"e4ad0380b3fcea74ee439b27fc378ad32982e2e904bf06f065d34883d4f9286917242f5776aefcd5097c67558f9c08b4"
        hex"6c52b8c0dbcfa202a00df4e4b9e63c47dfc23714811b87899f2a80124cf3d10fb0305cb649aff1b4ffddda43dd762cf9"
        hex"f20811e20db1418ba617a98335bfa39bfff214f14524c5d9433fc8a739a65fad399fbf9a2456df4e2d1cd6994dd3e247"
        hex"5185398c4e2db7ce314741a9ccc9c5964bea57a7237d2c3b27c016f4a44d1e4ae463d4382e64b09c67d592ebe08d9ced"
        hex"cb8839b0ea4788f49d8f65e678691ed139c90bb843a1bf473beff85817c5f09541ba84493e7e201bab3d0b9c7a821b7f"
        hex"96f498a14eb26eea0847d5e7ddb81eef6e7e0108ae1e9204baeff583f247256a359e0b45b2ffdc17378319c1647a224c"
        hex"f5a68a6e319c66e98f767a72f864ab4d9fd4549f552122c735a1bbae37bca633a679d336cff8cc11c7c4f4c396b8658d"
        hex"2e16e7deab6a29e7f9825159aa145c795298cbc871eb96a277b5325a354ae7cf05fda34b832b14e0e004d9a815f65ad3"
        hex"f9962c6d8681ebd2f24d2be9ca70cd239f92a8209856e6374fd158717137011013bd388d8f603de20dc8f11ee2958d75"
        hex"599f4d185dc80fd6aad1e98ac90406dec3313179ccb9fd938b1a9239f394f2739b2062dcc77805b75e214b9d253aafcf"
        hex"3c62739cf59748917dfe2a71ab465815a7da79ad7f71c239c82d8872fe48d5e8516d35cdf4cf41a80244c08315ce7812"
        hex"36ee052e23969975e9a9ce96fb1766eb48e47502d7ed8c46d76777a309aea175e3937017476db65a0ec7bdfd75e0e31e"
        hex"3db321eb40f57cebaa3cf69b973a48259679d12fe58fb4d8b5d48f3848b1a6688b8bae6d2ae41b578c1ac6e7bec2556f"
        hex"6ff40a2b509c407aa775e0408c5156a68979f837668cc18ecfb0d635e2ff814cf54865c4c468bb6439e9a3837141b9c9"
        hex"518d5ee525f4a69cd0e312ac76d7caba382ed8946fb868a7b5b7c5a2baa3b37a1c90a02ed3988959df2c9878d6a33621"
        hex"95f395ce0438558f378bd9bd0e5b4137b02f800765ca074c8310fecf28eb6fb655c1df5f97181a2535d1b13bb7187adc"
        hex"bd446be4b4b4457b43ffb245239340db5a03a8f11a9d95d06600bc6513d8a7e3a89af25290cf421d2670a52039f554e0"
        hex"b75d0dcdc44c4932d9892c721b255ceaafe8eb5c2d2df1770511f877a619f6f672e3540620895e1f4d00102ecec40076"
        hex"dd4e98139930018227bb34d541e120a69e2c6895a98a1df287434d9e7e9857993e";

    /// 1,697 bytes: the length of an output with a 512-byte memo.
    function memo() internal pure returns (bytes memory c) {
        c = bytes.concat(CT, new bytes(512));
        for (uint256 i = 1185; i < 1697; ++i) {
            c[i] = bytes1(uint8(i * 37 + 11));
        }
    }
}
