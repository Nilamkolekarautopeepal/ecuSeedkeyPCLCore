import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as enc;
import 'package:pointycastle/digests/ripemd160.dart';

enum SeedKeyIndexType {
  greavesAdvantekBs6A46(3),
  sanitasBoschBs6Prod(1),
  sanitasAdvantekBs6Prod(2),
  sanitasAdvantekBs4Prod(3),
  koelBoschBs4(4),
  flashKoelBoschF6Cpcb4(5),
  sanitasAdvantekBs6A46(6),
  seedkeyalgoVecvBoschBs6(7),
  seedkeyalgoVecvDelphiBs6(8),
  seedkeyalgoVecvAmtBs6(9),
  seedkeyalgoBoschCv54(10),
  seedkeyalgoVecvDelphiTcic(11),
  greavesBoschBs6Prod(2),
  atulAdvantekBs6A46(4),
  tvsAdvantekBs6A46(5),
  greavesSedemacBlBs6(7),
  greavesSedemacAppBs6(8),
  greavesSedemacBs6(9),
  seedkeyalgoVecvBoschBs6_01(11),
  koelAutoBs4(12),
  koelCpcb4LowHpEcu(13),
  koelCpcb4HighHpEcu(14),
  koelCpcb4MidHpEcu(15),
  koelNiraSeedkeyalgo(16),
  koelGcuSeedkeyalgo(17),
  tataDnox(31);

  final int value;

  const SeedKeyIndexType(this.value);

  // ✅ API String → Enum mapping
  static SeedKeyIndexType? fromApi(String? value) {
    switch (value) {
      case "GREAVES_ADVANTEK_BS6_A46":
        return greavesAdvantekBs6A46;

      case "SANITAS_BOSCH_BS6_PROD":
        return sanitasBoschBs6Prod;

      case "SANITAS_ADVANTEK_BS6_PROD":
        return sanitasAdvantekBs6Prod;

      case "SANITAS_ADVANTEK_BS4_PROD":
        return sanitasAdvantekBs4Prod;

      case "KOEL_BOSCH_BS4":
        return koelBoschBs4;

      case "FLASH_KOEL_BOSCH_F6_CPCB4":
        return flashKoelBoschF6Cpcb4;

      case "SANITAS_ADVANTEK_BS6_A46":
        return sanitasAdvantekBs6A46;

      case "SEEDKEYALGO_VECV_BOSCH_BS6":
        return seedkeyalgoVecvBoschBs6;

      case "SEEDKEYALGO_VECV_DELPHI_BS6":
        return seedkeyalgoVecvDelphiBs6;

      case "SEEDKEYALGO_VECV_AMT_BS6":
        return seedkeyalgoVecvAmtBs6;

      case "SEEDKEYALGO_BOSCH_CV54":
        return seedkeyalgoBoschCv54;

      case "SEEDKEYALGO_VECV_DELPHI_TCIC":
        return seedkeyalgoVecvDelphiTcic;

      case "GREAVES_BOSCH_BS6_PROD":
        return greavesBoschBs6Prod;

      case "ATUL_ADVANTEK_BS6_A46":
        return atulAdvantekBs6A46;

      case "TVS_ADVANTEK_BS6_A46":
        return tvsAdvantekBs6A46;

      case "GREAVES_SEDEMAC_BL_BS6":
        return greavesSedemacBlBs6;

      case "GREAVES_SEDEMAC_APP_BS6":
        return greavesSedemacAppBs6;

      case "GREAVES_SEDEMAC_BS6":
        return greavesSedemacBs6;

      case "SEEDKEYALGO_VECV_BOSCH_BS6_01":
        return seedkeyalgoVecvBoschBs6_01;

      case "KOEL_AUTO_BS4":
        return koelAutoBs4;

      case "KOEL_CPCB4_LOW_HP_ECU":
        return koelCpcb4LowHpEcu;

      case "KOEL_CPCB4_HIGH_HP_ECU":
        return koelCpcb4HighHpEcu;

      case "KOEL_CPCB4_MID_HP_ECU":
        return koelCpcb4MidHpEcu;

      case "KOEL_NIRA_SEEDKEYALGO":
        return koelNiraSeedkeyalgo;

      case "KOEL_GCU_SEEDKEYALGO":
        return koelGcuSeedkeyalgo;

      case "TATA_DNOX":
        return tataDnox;

      default:
        return null;
    }
  }
}

class ECUCalculateSeedkey {
  Future<int> calculateSeedkey({
    required SeedKeyIndexType index,
    required Uint8List seed,
    required List<int> keyOutput, // Used as a reference list
  }) async {
    try {
      keyOutput.clear();
      final seedHex = seed
          .map((b) => b.toRadixString(16).padLeft(2, '0').toUpperCase())
          .join();
      print("🔑 calculateSeedkey index=${index.name} seed=$seedHex");
      switch (index) {
        case SeedKeyIndexType.koelAutoBs4:
          final hash = getHash(seed, "KOEL_AUTO_BS4");
          keyOutput.addAll(hash.sublist(0, 8));
          break;
        case SeedKeyIndexType.koelCpcb4LowHpEcu:
          final hash = getHash(seed, "KOEL_CPCB4_LOW_HP_ECU");
          final int lengthToCopy = seed.length < 8 ? seed.length : 8;
          keyOutput
            ..clear()
            ..addAll(hash.sublist(0, lengthToCopy));
          print(
            "✅ Algo KOEL_CPCB4_LOW_HP_ECU: Copied $lengthToCopy bytes from hash.",
          );
          break;

        case SeedKeyIndexType.koelCpcb4HighHpEcu:
          final hash = getHash(seed, "KOEL_CPCB4_HIGH_HP_ECU");
          int len = seed.length < 8 ? seed.length : 8;
          keyOutput.addAll(hash.sublist(0, len));
          break;
        // case SeedKeyIndexType.koelCpcb4LowHpEcu:
        //   // 1. Get the RIPEMD160 hash using the Low HP salt
        //   final hash = getHash(seed, "KOEL_CPCB4_LOW_HP_ECU");

        //   // 2. Exact C# logic: If seed length < 8, use seed length; else use 8.
        //   int lengthToCopy = seed.length < 8 ? seed.length : 8;

        //   // 3. Clear and add exactly the required number of bytes
        //   keyOutput.addAll(hash.sublist(0, lengthToCopy));

        //   print(
        //     "✅ Algo KOEL_CPCB4_LOW_HP_ECU: Copied $lengthToCopy bytes from hash.",
        //   );
        //   break;

        case SeedKeyIndexType.koelCpcb4MidHpEcu:
          final hash = getHash(seed, "KOEL_CPCB4_MID_HP_ECU");
          keyOutput.addAll(hash.sublist(0, 8));
          break;

        case SeedKeyIndexType.koelNiraSeedkeyalgo:
          keyOutput.addAll(_calculateSeedForNira(seed));
          break;

        case SeedKeyIndexType.koelGcuSeedkeyalgo:
          final secret = utf8.encode("SecretKey_UDS_12");
          final inputArray = Uint8List(20);
          inputArray.setRange(0, 4, seed);
          inputArray.setRange(4, 20, secret);

          final hash = sha1.convert(inputArray).bytes;
          keyOutput.addAll(hash.sublist(0, 4));
          break;

        default:
          print("Algo not implemented for index: $index");
      }
      return 0;
    } catch (e) {
      return 1;
    }
  }

  /// Nira Mathematical Algo
  Uint8List _calculateSeedForNira(Uint8List seedArray) {
    const p = 3097;
    const q = 53781;
    const r = 3740;
    const s = 42301;

    // Convert bytes to hex string then to ulong equivalent
    String hexSeed = seedArray
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    int mx = int.parse(hexSeed, radix: 16) & 0xFFFF;

    for (int i = 1; i <= 50; i++) {
      int nx = (p * mx - q) & 0xFFFF;
      mx = (nx ^ s) & 0xFFFF;
    }

    int lx = (65536 - mx) & 0xFFFF;
    int key = ((lx ^ s) + r) & 0xFFFF;

    // Convert to Big Endian Byte Array
    ByteData bd = ByteData(2);
    bd.setUint16(0, key, Endian.big);
    return bd.buffer.asUint8List();
  }

  /// AES Encryption (Equivalent to AesCryptoServiceProvider)
  Uint8List encryptAes(
    String clearTextHex,
    String secretKey,
    String initVectorHex,
  ) {
    try {
      // Setup Key (Pad to 16 bytes)
      List<int> keyBytes = utf8.encode(secretKey.padRight(16, '\0'));
      if (keyBytes.length > 16) keyBytes = keyBytes.sublist(0, 16);

      final key = enc.Key(Uint8List.fromList(keyBytes));
      final iv = enc.IV(_hexStringToByteArray(initVectorHex));
      final encrypter = enc.Encrypter(
        enc.AES(key, mode: enc.AESMode.cbc, padding: 'PKCS7'),
      );

      final encrypted = encrypter.encryptBytes(
        _hexStringToByteArray(clearTextHex),
        iv: iv,
      );

      // Return only first 16 bytes as per C# logic
      return Uint8List.fromList(encrypted.bytes.sublist(0, 16));
    } catch (e) {
      return Uint8List.fromList([0, 0, 0]);
    }
  }

  Uint8List _hexStringToByteArray(String hex) {
    String cleanHex = hex.replaceAll(" ", "");
    if (cleanHex.length % 2 != 0) cleanHex = "0$cleanHex";
    final data = Uint8List(cleanHex.length ~/ 2);
    for (var i = 0; i < cleanHex.length; i += 2) {
      data[i ~/ 2] = int.parse(cleanHex.substring(i, i + 2), radix: 16);
    }
    return data;
  }

  Uint8List getHash(Uint8List seed, String seedKeyName) {
    Uint8List sSeed;

    switch (seedKeyName) {
      case "KOEL_AUTO_BS4":
      case "KOEL_CPCB4_MID_HP_ECU":
        sSeed = _internalHexToBytes("15FBED0C4AFCF8770385D4475BFB9F35");
        break;
      case "Sanitas_BOSCH_BS6_PROD":
        sSeed = _internalHexToBytes("F633E29B600729855EEB398C199BBE88");
        break;
      case "KOEL_CPCB4_HIGH_HP_ECU":
        sSeed = _internalHexToBytes("11EFF5AC7163FECC1225B994B70A0257");
        break;
      case "KOEL_CPCB4_LOW_HP_ECU":
        sSeed = _internalHexToBytes("1D61F1BCB3E83A7284E8BF2981DE7ED7");
        break;
      default:
        sSeed = Uint8List(16); // Fallback
    }

    // Combine sSeed + seed
    final combined = Uint8List(sSeed.length + seed.length);
    combined.setAll(0, sSeed);
    combined.setAll(sSeed.length, seed);

    // Process RIPEMD160
    return RIPEMD160Digest().process(combined);
  }

  /// Private helper for the standalone method
  Uint8List _internalHexToBytes(String hex) {
    String cleanHex = hex.replaceAll(" ", "");
    if (cleanHex.length % 2 != 0) cleanHex = "0$cleanHex";
    return Uint8List.fromList(
      List.generate(
        cleanHex.length ~/ 2,
        (i) => int.parse(cleanHex.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );
  }
}

// class GetHash {

//   Uint8List getHash(Uint8List seed, String seedKeyName) {
//     Uint8List sSeed = Uint8List(16);

//     switch (seedKeyName) {
//       case "KOEL_AUTO_BS4":
//       case "KOEL_CPCB4_MID_HP_ECU":
//         sSeed = _hexStringToByteArray("15FBED0C4AFCF8770385D4475BFB9F35");
//         break;

//       case "Sanitas_BOSCH_BS6_PROD":
//         sSeed = _hexStringToByteArray("F633E29B600729855EEB398C199BBE88");
//         break;

//       case "KOEL_CPCB4_HIGH_HP_ECU":
//         sSeed = _hexStringToByteArray("11EFF5AC7163FECC1225B994B70A0257");
//         break;

//       case "KOEL_CPCB4_LOW_HP_ECU":
//         sSeed = _hexStringToByteArray("1D61F1BCB3E83A7284E8BF2981DE7ED7");
//         break;
//     }

//     final combined = Uint8List(sSeed.length + seed.length);
//     combined.setAll(0, sSeed);
//     combined.setAll(sSeed.length, seed);

//     final digest = RIPEMD160Digest();
//     return digest.process(combined);
//   }

//   Uint8List _hexStringToByteArray(String hex) {
//     hex = hex.replaceAll(" ", "");
//     if (hex.length % 2 != 0) hex = "0$hex";

//     final result = Uint8List(hex.length ~/ 2);

//     for (int i = 0; i < hex.length; i += 2) {
//       result[i ~/ 2] = int.parse(hex.substring(i, i + 2), radix: 16);
//     }

//     return result;
//   }
// }
