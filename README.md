
# Caliptra firmware and software

This repository contains firmware, libraries, and tools related to the
[Caliptra Project](https://github.com/chipsalliance/caliptra).

## Documentation

- [Caliptra ROM Module Specification](/rom/dev/README.md)
- [Caliptra FMC Module Specification](/fmc/README.md)
- [Caliptra Runtime Module Specification](/runtime/README.md)
- [libcaliptra Guide](/libcaliptra/README.md)
- [Caliptra GitHub GCP Runner Infrastructure](/ci-tools/github-runner/README.md)

## Release history

The tables below list all official ROM and FMC+Runtime firmware releases. For
ROM releases the SHA256 is the digest embedded inside each ROM binary (it
covers all ROM bytes before the `RomInfo` struct, using the builder's
word-reversed hashing convention), and the SHA384 is computed over the entire
raw ROM binary. Both the no-log (`caliptra-rom.bin`) and with-log
(`caliptra-rom-with-log.bin`) variants are included. For FW releases the
SHA384 hashes are the digests stored inside the firmware image manifest's TOC
entries for the FMC and Runtime images — they are **not** hashes of the
firmware bundle file itself. The `rom-1.0.3` entry was built from source
because its GitHub release does not contain pre-built binary artifacts. The
`RTL` column indicates which [caliptra-rtl](https://github.com/chipsalliance/caliptra-rtl)
release(s) each ROM or firmware binary is known to be compatible with.

These tables can be regenerated or extended by running:

```shell
cargo xtask release info --markdown --build
```

### ROM Releases

| Version | RTL | SHA256 (no log) | SHA256 (with log) | SHA384 (no log) | SHA384 (with log) | Git Commit | SVN |
|---------|-----|-----------------|--------------------|-----------------|--------------------|------------|-----|
| [rom-1.0.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-1.0.0) | 1.0 | `6bbe42fcda193d19b371ba39d41f515bbb06d1e7381b2aa8f41057cb27d6e286` | `60f31e3c65577e5dbaac05bd5d754ab927af05557844bebb3affbca88d59b483` | `73bf24f7285b08137e03a8d6dbaca3bf03f8651eb319c4409ac8767be62fd90724aa8545261a4994d93c21f5ab1a904a` | `70348fa78230ebff9cffbc98c120d22f876b7cd41f630bbf740e7f0e99aeb7676a37699889c35ef3842c5622d3287f80` | [`e61eb66`](https://github.com/chipsalliance/caliptra-sw/commit/e61eb66bfcd42e56438c1548272c7b568ce9f8d0) | 0 |
| [rom-1.0.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-1.0.1) | 1.0 | `5c509ab7299c20e10cb2c4d32341f039ed77fa29ce36e8baeafa0c79feef4642` | `67e538ca65e0c690e8c3f955c3f19a052c8ea347ddb90a6cbf226e73f1c8e4fc` | `b364341552d08e63b3294914a319e697cf8b8b937604bcd28bc3e15bd6e32315cd403ba69f064bfd3c447baad012864e` | `4da8decde59f3bebd8d7a31db7c8d7f4596da29ea0db44dcbf3848430d57b1155c8da3e6b1a9d9ab08391c89c4351799` | [`9342687`](https://github.com/chipsalliance/caliptra-sw/commit/9342687085d98201ea8b1e62cae6fdf6e0b816d9) | 0 |
| [rom-1.0.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20240522_1) | 1.0 | `604dd02bba786bba5d9e7284bcd99f42d314ccb5d3b9ff080aca7477b2d5bcb7` | `f69d4fba7f1bdbc2cbd3682f807e0d144ad227a0eaf0afd455f7d6931453a10c` | `7b3b83b569a5a4e1fc6f49be988aa5ac49ed579ad166708c022b330e6bbc02bcb19067debbe3bb944a3e9a5441794817` | `f51fdcf0fc460f005f37e908229851fd1fd3dfc21d54ad6fdab132844974a4264a4524b75bb82ab039e0b52b55768630` | [`30887b7`](https://github.com/chipsalliance/caliptra-sw/commit/30887b76d9e315022448eb9fd734779d63901d6b) | 0 |
| [rom-1.0.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-1.0.3) | 1.0 | `6d02fb958125550a641546c1dde5a31a6e4ac8f9c54cdb38da4815295b533add` | `13ea3613a6803431146b6974f1fb3587bd56c8ea0238f3c30b0819270ca848cb` | `e18a393e604230509d468205972185fe1b55e6a39a088a40ecc46c7e82749110e3c0287de565cd735aaf0e3bcf19e003` | `94851338e4ab00ce6ea7e3d0bdd568791545b9b92936a8fd0741a8efced4c79fe75ae98dfbf29014b46b8d566607698b` | [`e8e23d9`](https://github.com/chipsalliance/caliptra-sw/commit/e8e23d91448b5a16114cd8654ff7d3156bf3afcd) | 0 |
| [rom-1.1.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20240807_0) | 1.1 | `875d30a2e26d55c35ad9cbc0affc3db057d40cebdd6f3e31c7c39b5ae34d4491` | `34e015d6d8c44109576aee80cd8428bea27286d34af3704a48c395c1fc32a424` | `b92ed17a39ce58d5b58c697aa6b7959d51282219ea14d7a9eafaed9bd78bfb94138bc5dd6c48b760990165094abc7e01` | `ff37afba4b438f306da48885b87badd9506c5cf6cbef3bacdf013d148878dad889f688fcaa46bc19ed14b0ca25068fe8` | [`51ff0a8`](https://github.com/chipsalliance/caliptra-sw/commit/51ff0a89f169bbf8e06acb49b31db555e99fefb6) | 0 |
| [rom-1.1.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20250107_0) | 1.1 | `37f8f863a2b563757db9caec87b5c901765515e0ac61fe6f8da766b262638702` | `0212785561da4479f3a14aa516c8a6db0a887b428a3a9053bf5f2ea529a5d6bd` | `7af29db7dca485a6ede47cf78330973b97eaba1bb3c0eb7482c73cde8d128d7a151a54d5ecd8b2cc3b1e73bea0910ebd` | `71f54d7806a0a4c5055cf50a78f4286c484fd1bd548443e291722ea6b52ec17e7c10a90380da24a6a6167db88b13fc77` | [`d6713db`](https://github.com/chipsalliance/caliptra-sw/commit/d6713db2a9d7d36409ff4c92e35f4ba7f56169df) | 0 |
| [rom-1.2.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20241202_0) | 1.1 | `de1a164d2431459cd61b80f989c9b59a22fc132dc664e6cbd4eddca734b93c3b` | `af44c1c1a7763c7197a9497112e3f3ad3224fe895c8713510543282330407484` | `6759cb95de60d8f58e44f9b8a0b5512d9e8aa6c5cef450484b887cb7d8d6d8ad4fedb0c646bdd30852b6a85f6aa84d95` | `64da5237e2412bcbd203db756136e474e2d8d078d8752b68bddd5b9717563abeecd27874ac0eead1bc777a4f01f5fc24` | [`3b50c6a`](https://github.com/chipsalliance/caliptra-sw/commit/3b50c6ab227bba973da2e6ca33a0a5012fde7146) | 0 |
| [rom-1.2.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-1.2.1) | 1.1 | `9bd5537f638c8b3c31049c65a40f1e2707c29c3ac5fccf7619d97cbfc91ef63a` | `09c969992d39a5826356de6a6ef5c161b4df93bfa6b7e62843d992afd2ce3575` | `e0c765f73fde81abd594f38a999abb8a0b07df65f88dbc3621c904db9ebe85e59cf4af7257378434c72434ae2ec41dbc` | `621de3ecba31f4864b64817eaba123bcc0f5f8ca7860b302a7b98b20e407ecf00d8bf403181575069b83063954b141b3` | [`d503d9e`](https://github.com/chipsalliance/caliptra-sw/commit/d503d9e42e67e4a1acf90542561981dd51fafc26) | 0 |
| [rom-2.0.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.0.0) | 2.0.2+ | `34340911bda1d1e162a4ce74e6b00b79ef14fd0625f39d0420fc882a8f865a04` | `58505d9ca0b7d35607ef737c14d1b860a6140548ec655d68b3b08761f9518011` | `fe713cc28b370457ba16041e7f9a0f72de8249b6cd958b077cef9bc53e734bcff98368dbe33417e4aaa9f914192709c2` | `721e9dd57ef1738c3bbc49f8f9461395f30c448a5ba16240eaac986893fd2fd94c67be603008779a8e58e797f73dac07` | [`62c8009`](https://github.com/chipsalliance/caliptra-sw/commit/62c8009df12bb5e6d63479e82b8335aaa8ba84c6) | 0 |
| [rom-2.0.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.0.1) | 2.0.2+ | `c59fb3d1577c9390060ad23d0e1a3d657b38d3f3d0f995102c0cd76718792260` | `d97d8a56581419143f6eb75d922bba845eb9887e48f38aabd060e386e57efb6d` | `c19abd419720eeb5dad7beb20e587185bf0aa61546cbbc6514f56edc041730d6c9831175156c8d19e087f733ebbb382e` | `4f718dcda9ca6d4237db7f7fdcb9903ce629354ecae5605622fadb0575a4c1066902102085122d4c3b860bb66c2c64b7` | [`3824083`](https://github.com/chipsalliance/caliptra-sw/commit/3824083e4632ecbdff50aa2e723e89fa42d9dcf6) | 0 |
| [rom-2.0.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.0.2) | 2.0.2+ | `87422a3bbfabb277fa3c5cd3ea1118d7aae9a7c9483125b48b03eb29e8c12a4c` | `e977291bf7662327a45d2db252f420b930a0480c2f40a112c334ddea41f14d1a` | `a2a76fe0ef50fb1076a02f35c174ae01aec49816f86693438301807874274d0a4a1fc56b9aaaf6cb7bffcf0ad441f09c` | `516dc77518b344ae9c4eddda195ee7a0a4503a0ea8854ab1ab9e18abc725425550b501a95decc31bda97541442436e58` | [`473ae25`](https://github.com/chipsalliance/caliptra-sw/commit/473ae25561881ab9eca8b84e0ea14e43d18e1993) | 0 |
| [rom-2.0.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.0.3-1) | 2.0.2+ | `27c1070e228fe1c6244fb59512024ae176c1780a6b895610cde4a570c3132282` | `8fe2e73bde4460e1da4b6ed8b05673eb3989e332623da8c5055dced1ebcba39d` | `a85dd7b115ad252e0564ce3d5367bcba46a4ac63990269740544b128d54844313edbab9f8bdb572381657d0b1e1c9426` | `a35ec90db2e0c6a76f39b048225d680d38f25c3ab1efde51483febd12d1a41c4f84f63747ace70a6c2e2f729b4b604f1` | [`bf9ca63`](https://github.com/chipsalliance/caliptra-sw/commit/bf9ca633dd252709674d380a97f4eb03f6bf94ba) | 0 |
| [rom-2.0.4](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.0.4) | 2.0.2+ | `caa409dfc32849543535971d46bbd20c833adebb57f788dfdc8c5332f95e41be` | `5c11168430bba90917330a0e5e3562c593efff9996e17ec1286b8f6d6f366c6e` | `df53097e93335c91658d1b4e23266a0774554bb0528a4e728569655b7d40be4ca34d62af03978a86a38b110bad04816c` | `8eccd977dd379f8ba1a866e38410f933f959cf29b93d494788608d77b9723dc73274faf1a34782cfc032ce8a14e58b71` | [`a32ac08`](https://github.com/chipsalliance/caliptra-sw/commit/a32ac08170df3018580f45db2304fea35e3362d0) | 0 |
| [rom-2.1.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.1.0) | 2.1 | `d4cfdc9e413adc37c0079e1db7e88c1d4d049e0f19480d00e1f9898b6d2c21a7` | `99ba0ba9b4c5961a4749129458483f7b4b5222c3e5b33af092d991ae1eeb25ff` | `0d59b814c836b721f41bdd62cd46df5cf412e3ce673c6004f90f4cdb9645e57082cc0a6615aa26744eefd9629c189cca` | `4a7b5c2005562b1624f12ebdb771c2ba4b99ce0afc5ebadad0f520e6e25bab5b4c59c4f320f075608f97b93574242a86` | [`a72a76f`](https://github.com/chipsalliance/caliptra-sw/commit/a72a76f234d9f7069ddd1e8b8ebef30a9c3fa326) | 0 |
| [rom-2.1.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.1.1) | 2.1 | `028268971f9514409caa4846dfa3e82faf20e8efec69123da97e00a3cdb04e1d` | `512c69c828f0cca54b858937003dfd72fc799abd8078534f3cef27fc03302aeb` | `721657be76a4ac343cd3141d4d3a52ca9623590a40dace54dd022e321fcdab1b2050f5c2e9ca868c0a9786723695db69` | `4583491bd505f1b7d01e43376362741086ace56073e20096fac8bff04f73128a85ef11d5bbbb806dacca04fb298c692d` | [`510a23a`](https://github.com/chipsalliance/caliptra-sw/commit/510a23adbc911e8e72708799daba964ec045ef25) | 0 |
| [rom-2.1.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.1.2) | 2.1 | `dbbad82e69424eba84cca107d51e05f21b5da238863d258bb348c39c3d963ca3` | `3a402d149bfa51d9f4102a3127cd2c90ffa0a6e5b95b5d64d14a0cdbdd174e91` | `94433c2542a2e9180063c58cf49001f024aa5a63794bdd523fa9c8ffdaaeb59d7ba661e7b096c7de9270a361ce261c68` | `39afe109ca469e801625c1361fef55635b140e3549c1282ba425d36e7e63e2632a0a4a030990ee2f16e9d34fe5438f39` | [`45de392`](https://github.com/chipsalliance/caliptra-sw/commit/45de392fb186756bb5c0770e38a5709e3fdc7acb) | 0 |
| [rom-2.1.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.1.3-1) | 2.1 | `e7911d2c6f69f6f05f9292ce62e9efd4d78d83b589497096373b351caeab53e3` | `ab0aeddbe4f660dc3cdb6f3221dce2ada1f6d0593a403b0b12d9eb5cc5c632eb` | `2ebee80944f976c8bf82bd977b37f330e604b39b90ca825e8dd8ce6e209939939f55f69c586145af394a848d54e26e1d` | `daf28adb6b568739188a492c1497cdcfdb09618dc86966792a3bf5c4f775d7a30b97f604ac6670148382bf79cc7b1ea9` | [`dd1e79d`](https://github.com/chipsalliance/caliptra-sw/commit/dd1e79d5bf55a9bd5bdb05915757eaf34844145d) | 0 |

### FMC+Runtime FW Releases

| Version | RTL | FMC SHA384 | Runtime SHA384 | Git Commit | SVN |
|---------|-----|------------|----------------|------------|-----|
| [fmc-1.0.0 / rt-1.0.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/rt-1.0.0) | 1.0 | `442ff0ea0e4661f984a9cff4ecb32d960898c6e8978c9fafaa7b6e199f53f7ecca15a4c5280b6aefd7b2941a31fadcf1` | `af0e463499a3c3ccf9f0a2b6f8b8cfc7d4075ccf0f4258685b10620e763e14c8b3b97d72ef5e1356001ec67820a95756` | [`cddb376`](https://github.com/chipsalliance/caliptra-sw/commit/cddb376171e1e39f16484b44965a68e93fcb461a) | 0 |
| [fmc-1.0.2 / rt-1.0.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20240522_1) | 1.0 | `d725fab9c02ef81d6fc3327443c569c3707608de36183d5236cb784bd5d70afb253613be59fdf72c5d0ddeb134fd4907` | `92f057c0f4cf1dd026433fe49a216520916eed4f7522162d903f225904371e14413e138c8239bca647c0e2d7814efe93` | [`30887b7`](https://github.com/chipsalliance/caliptra-sw/commit/30887b76d9e315022448eb9fd734779d63901d6b) | 0 |
| [fmc-1.1.0 / rt-1.1.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20240807_0) | 1.0, 1.1 | `493f979282a01779783b7edaa6f0e114b7b12f963e514e5f6e7dcfb02b627546d5d0b1fcfcfeebe6da09deae5d200ff6` | `adfc57dfead8a290bb71a92bab1317d6cca0f8c1e2b74d0a181e0136865783c0f6158ccabf2cc6a26c4071a250d21f3f` | [`51ff0a8`](https://github.com/chipsalliance/caliptra-sw/commit/51ff0a89f169bbf8e06acb49b31db555e99fefb6) | 0 |
| [rt-1.2.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20250205_1) | 1.0, 1.1 | `3c205680003c6e9d7064456de1f3c690256a68ad29739ff40e5c46a677d82ee7d044bd7f322642d4df6e2a7cafe63bcf` | `002809d7387f0bc6ce16e09e1f585d05c0a7557083c52586d95fc576a725999a9e229badfdedc2c78aeeb4a5e9a3471b` | [`951209a`](https://github.com/chipsalliance/caliptra-sw/commit/951209a31c4373658f89e4b1211f3a557731c7d9) | 0 |
| [rt-1.2.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20250327_0) | 1.0, 1.1 | `45c6fdce6654e24eecf2351daa73a9c78a1c1cdc7623704e03f11e173624d68597f7f50d30abd2790528c8edd53d4c78` | `b6838fd4328d3729b34725ac4e79991760143e35483077ae3a7202f9fbff5eb9e5c72c1480457f1cf289eca7c131a52e` | [`98df57b`](https://github.com/chipsalliance/caliptra-sw/commit/98df57bbb7bb5746c4282ca0505fea3b0fa64ec4) | 0 |
| [rt-1.2.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/rt-1.2.2) | 1.0, 1.1 | `4b37512f0697e362d98b609699da612ad027dfd78b6315e71a6cff833dfb716c4ac809ca4cdc0e5368f0e0d94c1dcca2` | `09ce915a76c9e8d7725f2a9122135d886bc623daa655177c7f553d9dbfcc75432e6d489621c17eefc184dc49ab5462b7` | [`cccf641`](https://github.com/chipsalliance/caliptra-sw/commit/cccf6419a5952f89c3aa270102edd5da9a11c5ac) | 0 |
| [rt-1.2.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20251105_0) | 1.0, 1.1 | `21cd61a7659bcea8b9b9ff7bd9181bee4c4671c9e7aa24d67b727bdf1cae149b9883e144986af8d37195eff9ba9a9e51` | `89865e07491547ecfa6da9897edfd1c0a81a8143462d9628c5acf3e696b7857af31a82492a51e1b6734a24d01561d484` | [`1551253`](https://github.com/chipsalliance/caliptra-sw/commit/15512531781016c126dcb9ee6963410b6a9200b0) | 0 |
| [rt-1.2.4](https://github.com/chipsalliance/caliptra-sw/releases/tag/release_v20260312_0) | 1.0, 1.1 | `2ecc7de8e0de934e6c331fc8e8bc7a7bc4247a23f6cb5d17d5883c6ad91a632b4eb7070b90ad5114fec9f2e5070fe8a9` | `4aac73bfe46d09998445f2ee862e142540a24f5aa6a352f97707030daeb8c12f9a8e7d0d8a2310644c38ffe21a65fd0d` | [`84ca1a1`](https://github.com/chipsalliance/caliptra-sw/commit/84ca1a1edfd5c6fa72a44e0e3354bb40b166ffde) | 0 |
| [rt-1.2.5](https://github.com/chipsalliance/caliptra-sw/releases/tag/rt-1.2.5) | 1.0, 1.1 | `2ecc7de8e0de934e6c331fc8e8bc7a7bc4247a23f6cb5d17d5883c6ad91a632b4eb7070b90ad5114fec9f2e5070fe8a9` | `67406db51e0a2315361e14bd1c7263f1b106a3bda4b5774e43d573243ea3ffa8538ea0534e2b5c38e340112b9156b8c2` | [`b8d1f59`](https://github.com/chipsalliance/caliptra-sw/commit/b8d1f5916a778e2f34976ea021459fc6575032a2) | 0 |
| [rt-1.3.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/rt-1.3.0) | 1.0, 1.1 | `94431fd4f6915657617beea9160a541ec0762f2a9e1ecadc60a05017b651cec84b0bf7c618f886f4504f3093070f688c` | `e59fd0aea326349963d896a9fd34018eecb06b82a07982d9398ea3b0d0b9b524c8476c056dd7c1886061b4f131ad49ec` | [`86db68c`](https://github.com/chipsalliance/caliptra-sw/commit/86db68cf53067ed152a4e8388f4fcb04b805e647) | 0 |
| [rt-1.3.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/rt-1.3.1) | 1.0, 1.1 | `22beef5ccdb61c3c231ec5c8fe016051c1500970182524a962a7618458c7bf0edd9d1e8f63bd3e3513ef750fdd59cb1a` | `d7ceff7105dbdd50e45312c72fe0444272d2cf749b689f674006919eb7e26fcfe0fbb871798715da3f4ff5a8b63aac9b` | [`54565c2`](https://github.com/chipsalliance/caliptra-sw/commit/54565c255b9e4c4bf434b36e009dd427755b9b06) | 0 |
| [rt-1.3.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-1.2.1) | 1.0, 1.1 | `57f1327753e9b01c4d108c2417e21bd5d9de726f2e5e06ce5053bed345062bcba1f66573c8fd6d0d72519527cb1bb739` | `da0412599fd189aa8e96b72261276c3e4019b5db4e4a9fc37aa978f3a243d2fe136ec7e505791970993f53b8e4d6c186` | [`d503d9e`](https://github.com/chipsalliance/caliptra-sw/commit/d503d9e42e67e4a1acf90542561981dd51fafc26) | 0 |
| [fw-2.0.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.0.0) | 2.0.2+ | `472130e91363e1370c3fd20bc28b7e9c5f177d1546f73ec4ba880064e4bca3782c40f40a8412306777e6011fe8cdded1` | `d1ae602a36933198429702b875ebc9b221f6756666f986d6ab89fbf341fae02b8af8129f0f2b4c89518c6bc9612cd7e3` | [`8efce03`](https://github.com/chipsalliance/caliptra-sw/commit/8efce0337cc5501274694e9b7c3a0df077cafdde) | 0 |
| [fw-2.0.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.0.1) | 2.0.2+ | `4d9a757130dbc0236d8187f958626935b5566c8869fe266724d52a77a78361884ee140dc39b9c9a2d211b2b28321b5f2` | `f31899a4ede94bcc166eaf8c4692112637442b9179497ca9fd315947c1682d5327994b020b93c11d486203d028021fee` | [`1a77f86`](https://github.com/chipsalliance/caliptra-sw/commit/1a77f868342fc604add6a9e1a0811c7c7962fa9c) | 0 |
| [fw-2.0.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.0.2) | 2.0.2+ | `4725b305d2edacbced2e5492610bdb9740ca6c2e92914d166fec257e31e7862070f320f39537396c89d614961690aad5` | `a9ed45feb3fa718c10efcbb65bbc3e48943555be1c39595e595e31c04b0816171bb14096fcf67dbe731c9a4449fda5fd` | [`2707081`](https://github.com/chipsalliance/caliptra-sw/commit/270708118b0a08deef8807801a39c8c1edf6e976) | 0 |
| [fw-2.0.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.0.3) | 2.0.2+ | `261546c101c3cfb3432493b9a98ed078335ce82b40f0da5b1c25adaa0c203cf56859e4777f520fde68029e39043410fb` | `4966caf983f9fa92c2d7a5542ddfdf5756d88413d29080eaa35db8e0ff5428a020eb5d0cb70f13888fbf72e34a70dfa0` | [`e5ceee8`](https://github.com/chipsalliance/caliptra-sw/commit/e5ceee831f1b6b49a8d139a705133e47deab8711) | 0 |
| [fw-2.1.0](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.1.0) | 2.1 | `a34cb959b33bac15ca774275f10732a37f101bb159eb5ff6908fe88a8015469534f2a23fcc6c3f42d72bd71c6955d737` | `674c3caff5e834b044619e824d3f2c6d041d34a29d04bda081449d4ff2d1e00638b8ac4ec3389af50a1894a5799f452f` | [`7da3b01`](https://github.com/chipsalliance/caliptra-sw/commit/7da3b01b8b1806af0ec491c5e3e3e7cac91a3561) | 0 |
| [fw-2.1.1](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.1.1) | 2.1 | `8b97ccbe6204547986b2822c0ab11d442a1ff5f36c3b0ca82086e2cab94b315910da8842479044d02345b95e62636fb1` | `3b33f3d7ca764ce923a58642ec85edf53fbcb4fff3f5d3c839ac3ea10f4231269dae5862359bcf8de03c0f3dbd32a7c7` | [`24b1fff`](https://github.com/chipsalliance/caliptra-sw/commit/24b1fff1025975b737f7841d915bfd4456558116) | 0 |
| [fw-2.1.2](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.1.2) | 2.1 | `49c135c7ac8836db67aa5411f4af4966b573cadcf4b5d5713a4d9dbe93982ae7a478255cd13a0e8041d69a8d93def8cd` | `92551eba1917db1efe6e31db66c92bf479920de3d338679edad79a6c93ffabbaa0067034e5d5e5d1c5adb11d288ec4d0` | [`557fd1a`](https://github.com/chipsalliance/caliptra-sw/commit/557fd1a9864831a7d1cdfaffd3b33fd2e26f5e93) | 0 |
| [fw-2.1.3](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.1.3) | 2.1 | `872f80f6add2261a9368f3a8e71d50bd64db6be4a72bea194e78300c4e6d885959ce15844ce9c9665c0327ce29f12533` | `e466854dbfe3984070d38b587803c3385ad2698e45518dfd247809b0e96809c305b46c54c7bac0bc1ab6bf80f2b52c69` | [`b99535d`](https://github.com/chipsalliance/caliptra-sw/commit/b99535ded32492d6c23bbc56f95e787a1e275b59) | 0 |
| [fw-2.1.4](https://github.com/chipsalliance/caliptra-sw/releases/tag/rom-2.1.3-1) | 2.1 | `13ab82496a0cb5625a3af929cfe6a233bc7701d5cd9054187883fa033ee99566f2a44738485a349b9e7709c3bb856f9f` | `e3dc800c1fb2ee2e953c07c5eec2f23a1e4f7b09c050c63795d49976407df74cb19978cd3cbb0ef1fc399edee14cc1a2` | [`dd1e79d`](https://github.com/chipsalliance/caliptra-sw/commit/dd1e79d5bf55a9bd5bdb05915757eaf34844145d) | 0 |
| [fw-2.1.5](https://github.com/chipsalliance/caliptra-sw/releases/tag/fw-2.1.5) | 2.1 | `9aeb926f4fe5c21c009c40820936177477673f91d5f45eed3f1e04e916f0d5c77c7a23be3a66bccfaf91a96f851d1c08` | `b1123d96311711d22032d8b6af27bddea6044e6ee07220a27838164776f42a75b6c60fbf8b4c66b0991fe348555175c7` | [`100757c`](https://github.com/chipsalliance/caliptra-sw/commit/100757c292ac8290a540acdedae3260606fc9ead) | 0 |

## Directory structure

### [api](/api)

Definitions for the Caliptra mailbox and other basic firmware interfaces.

### [builder](/builder)

Tool for building the Caliptra firmware bundle.

### [cfi](/cfi)

Library containing Control-Flow Integrity attack countermeasure implementations.

### [ci-tools](/ci-tools)

Various tools used for Continuous Integration flows.

### [common](/common)

Common code shared across multiple other code modules.

### [coverage](/coverage)

Tool for collecting code coverage metrics from Caliptra tests.

### [cpu](/cpu)

Implementations of CPU-specific features such as NMI and Trap handlers.

### [dpe](/dpe)

DICE Protection Environment submodule (reference to its own repository).

### [drivers](/drivers)

A rust library containing drivers for the Caliptra hardware, intended to be
used by firmware running on Caliptra's RISC-V CPU.

### [error](/error)

Comprehensive list of all Caliptra error codes.

### [fmc](/fmc/)

"First Mutable Code", the code that the boot ROM measures and jumps to after
validation succeeds.

## [hw](/hw/)

Caliptra RTL submodule location and implementations of RTL based test environments for [verilator](/hw/verilated/README.md) and [fpga](/hw/fpga/README.md).

## [hw-model](/hw-model/)

A high-level testing library for instantiating and manipulating models of the
hardware. Intended to target multiple backends, including sw-emulator,
verilator, and FPGA.

### [image](/image)

Libraries for generating and verifying Caliptra firmware images.

### [kat](/kat)

Known Answer Tests for all cryptographic operations supported by Caliptra.

### [libcaliptra](/libcaliptra)

C-API library and example code for accessing Caliptra from its external interfaces.

### [lms-types](/lms-types)

Type definitions for the Leighton-Micali Hash-Based Signatures algorithm.

### [registers](/registers)

Register definitions for the caliptra hardware peripherals, generated from the RDL
files in the `caliptra-rtl` repo.

### [rom](/rom/dev)

"Read Only Memory", the code that is first executed when the chip is powered on.
Normally the ROM is part of the silicon.

### [runtime](/runtime)

Caliptra runtime environment that is responsible for all Caliptra functionality
after the boot process. This module is jumped to from FMC.

### [sw-emulator](/sw-emulator/)

Fast software-based simulation of the Caliptra hardware. This is the fastest and
easiest way to test changes to firmware, but fidelity may not be perfect.

### [systemrdl](/systemrdl)

RDL parser used in the creation of register definitions.

### [test](/test)

Test suites for various portions of the Caliptra implementation.

### [test-harness](/test-harness)

A library for building self-contained test firmware binaries. This sets up minimal infrastructure for panic-handling and provides macros for defining test cases in firmware.

### [caliptra-ureg](/ureg)

Register abstraction and code generator to create register libraries. The `registers` directory has a binary that creates the register code that includes caliptra-ureg.

### [x509](/x509)

Code used to build and verify the various X509-formatted certificates produced
by Caliptra.

## Building / Testing

To build Caliptra firmware or tools, you need a Linux installation with a recent
Rust toolchain. See [Getting started with
Rust](https://www.rust-lang.org/learn/get-started) for more information on
installing an up-to-date Rust toolchain. We use version 1.95 of the Rust
toolchain for all continuous integration.

### Checkout and build

```shell
git clone https://github.com/chipsalliance/caliptra-sw \
    --config submodule.recurse=true \
    --recurse-submodules=dpe
cd caliptra-sw
cargo build
```

### Testing in a hurry

To run all unit tests on the host CPU, and run all integration tests against the
sw-emulator:

```shell
# (from caliptra-sw/)
cargo test
```

To run a single emulator test:

```shell
cargo test -p caliptra-drivers test_doe
```

You may wish to get a primitive trace from the sw-emulator while running the
test:

```console
$ CPTRA_TRACE_PATH=/tmp/trace.txt cargo test -p caliptra-drivers test_doe
$ cat /tmp/trace.txt
<snip>
pc=0xf6
pc=0xf8
UC write4 *0x50002290 <- 0xffffffff
pc=0xfa
pc=0xb2
pc=0xb6
UC read1 *0x500022b5 -> 0xff
pc=0xba
<snip>
```

### Testing against Verilator

We use [Verilator](https://www.veripool.org/verilator/) to provides a
high-fidelity simulation based on
[Caliptra's RTL](https://github.com/chipsalliance/caliptra-sw). Running tests in
this environment can reveal bugs in the firmware, hardware, and the integration
between the two.

If you don't have verilator 5.004 or later installed, follow [these directions](/hw/verilated).

To run all the tests in verilator (this will take several hours):

```shell
cargo test --features=verilator --release
```

Sometimes you may only want to run a single test, like this
[pcrbank driver test](/drivers/test-fw/src/bin/pcrbank_tests.rs)
(hosted by the [driver integration tests](/drivers/tests/integration_tests.rs))
that can run in seconds:

```shell
cargo test --features=verilator -p caliptra-drivers test_pcrbank
```

To get a VCD dump of ALL waveforms while running the test, build with trace
support (`CALIPTRA_VERILATOR_TRACE=1`; this roughly doubles the build time):

```shell
CALIPTRA_VERILATOR_TRACE=1 CPTRA_TRACE_PATH=/tmp/trace.vcd cargo test --features=verilator -p caliptra-drivers test_pcrbank
```

To evaluate the model with several threads, set `CALIPTRA_VERILATOR_THREADS`
(default 1) when building. This makes one simulation faster, but uses more
cores per test.

You can open the vcd file with a tool like
[GTKWave](https://gtkwave.sourceforge.net/) to debug the hardware/firmware.

## Testing against FPGA

FPGA provides a fast environment for development with Caliptra RTL.
FPGA build directions and further details are available in
[this README](/hw/fpga/README.md).

For a streamlined development experience, use the [xtask FPGA flow](/xtask/README.md), which automates building, programming, and testing:

```shell
# Setup once per power cycle
cargo xtask fpga bootstrap

# Build and run tests
cargo xtask fpga build
cargo xtask fpga build-test
cargo xtask fpga test
```
