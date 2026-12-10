// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {HalvingSetup} from "./HalvingInvariants.t.sol";

/// The two L-02 failures of `HalvingInvariants` (vm profile, main 26d584c4), as fixed call sequences: the
/// shrunk sequences Foundry persisted, replayed on the same setup, with every check after every call. Both
/// runs end at the sunset (the tip at maxHeight - 1), and both failures were the test model's, not the
/// contracts':
/// - E1 / B6: the bound took the capacity at the tip; the queues finalize against `capacityAt(capHeight +
///   depth)`, and at the sunset capHeight is the tip + 144 (spec v0.11.1 item 53 (d)).
/// - the mint's PoW queue: at the sunset the first `finalizeMint` only takes BurnMint's snapshot and returns
///   false, the mint still Pending; the handler read "not Voided" as accepted and queued its amount in the ghost.
contract HalvingReplay is HalvingSetup {
    function _checkAll() internal view {
        _checkX1();
        _checkE2();
        _checkQueues();
        _checkCapacity();
        _checkForkBound();
    }

    function _do(bytes memory data) internal {
        (bool ok,) = address(hh).call(data);
        require(ok, "handler call reverted");
        _checkAll();
    }

    function _assertSunset() internal view {
        uint256 tip = lc.tipHeight();
        assertEq(tip, LC_MAX - 1, "the run reaches the sunset");
        assertTrue(lc.retired(), "retired at the sunset");
        assertEq(lc.capHeight(), tip + SUNSET_GRACE, "capacity runs 144 blocks past the tip");
    }

    /// L-02 (1): `E1 / B6: settled above the PoW above h: 899021719 > 860449218` under the tip-only bound.
    function test_L02_E1_bound_at_the_sunset_grace() public {
        _seqE1();
        _assertSunset();
        // The case is exercised: something settled in this run above the tip-only bound for its queue.
        bool aboveTip;
        uint256 n = hh.settledCount();
        uint256 xTip = uint256(lc.tipHeight()) + LC_DEPTH;
        for (uint256 k; k < n; ++k) {
            (uint8 qk,, uint256 h) = hh.settledAt(k);
            uint256 perQ;
            for (uint256 j; j < n; ++j) {
                (uint8 qj, uint256 amt, uint256 pj) = hh.settledAt(j);
                if (pj >= h && qj == qk) perQ += amt;
            }
            if (perQ > _capAt(qk, xTip) - _capRef(_kOf(qk), h)) aboveTip = true;
        }
        assertTrue(aboveTip, "settles into the grace");
    }

    /// L-02 (2): `the mint's PoW queue: 2507333630537 != 2507340016188` (the ghost one burn ahead).
    function test_L02_mint_queue_at_the_sunset_snapshot() public {
        _seqQueue();
        _assertSunset();
        assertGt(bm.snapshotInfo().epoch, 0, "the sunset took BurnMint's snapshot");
    }

    function _seqE1() internal {
        _do(
            abi.encodeCall(
                hh.flood, (40326579113845108191678580494431533118998286964109, 122655584662670974778946119173410921906)
            )
        );
        _do(abi.encodeCall(hh.fill, (2992559643, 1695885319, 823)));
        _do(abi.encodeCall(hh.advance, (1602898036437045843689462856585)));
        _do(abi.encodeCall(hh.flood, (48290604772596418528895624480141936194769830595967895813502, 32769440010)));
        _do(abi.encodeCall(hh.flood, (284861681822129639895146104057778546385869681050, 3484023041430443684789)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    313439666649745750354830924170484483334597640552894626070509026,
                    773484814413111430524842118068530304680930125860593494797032840966732,
                    4151421446
                )
            )
        );
        _do(abi.encodeCall(hh.flood, (3644, 1000167)));
        _do(abi.encodeCall(hh.flood, (12637978412971184396935653655433, 4098860540396165106351660647111833539436369)));
        _do(
            abi.encodeCall(
                hh.flood,
                (7478314571941334457569253031845173, 8064007091563849719120002666907686499498720351621539693501)
            )
        );
        _do(abi.encodeCall(hh.flood, (9434, 3915)));
        _do(abi.encodeCall(hh.flood, (159331385498719222271327167680649688500632947600, 179646536584438433361079610)));
        _do(abi.encodeCall(hh.flood, (1, 266868869021562475737351631212493936621)));
        _do(abi.encodeCall(hh.fill, (19631, 11386, 6391)));
        _do(abi.encodeCall(hh.flood, (15604, 9228)));
        _do(abi.encodeCall(hh.flood, (21932918701802873373735955509, 18)));
        _do(abi.encodeCall(hh.fill, (2596, 19635, 2502)));
        _do(abi.encodeCall(hh.advance, (502270)));
        _do(
            abi.encodeCall(
                hh.flood, (1688, 76022627602208157115006038925428331711754817516406054523898595700623933814824)
            )
        );
        _do(abi.encodeCall(hh.advance, (8040043448763364094964)));
        _do(abi.encodeCall(hh.flood, (9567, 17828)));
        _do(
            abi.encodeCall(
                hh.fill, (97162106520185576741385677799334712483667047, 430500797783327385663119606597426574690, 1)
            )
        );
        _do(
            abi.encodeCall(
                hh.fill,
                (808996395696444345708770006164820227578360531185582588048, 6790, 19385518380839257607766731202601517)
            )
        );
        _do(abi.encodeCall(hh.advance, (26973399686817631324097725751904605454502857272247002349236049963046911219)));
        _do(abi.encodeCall(hh.fill, (14757, 12506, 999997900000001)));
        _do(abi.encodeCall(hh.advance, (307093603375936702302511645963901692336726735168907394702)));
        _do(abi.encodeCall(hh.flood, (127765792598879412454713, 12901224174014)));
        _do(abi.encodeCall(hh.advance, (146818685955579185724501957265607682309518108277)));
        _do(abi.encodeCall(hh.advance, (98508)));
        _do(abi.encodeCall(hh.advance, (659704716381480210977919529744454140854941)));
        _do(
            abi.encodeCall(
                hh.fill,
                (2137823175086985674869837223746, 2035882738160313806767950655991792059029202299751931, 1700393743127)
            )
        );
        _do(abi.encodeCall(hh.flood, (40163323920835681161441429, 95800491016522491178894)));
        _do(abi.encodeCall(hh.advance, (53763551580257066875358139955787246981863)));
        _do(abi.encodeCall(hh.flood, (14635, 143904)));
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    394893986015212220178114093571530159038135487418438261459467849669871,
                    452319750329613181568935012602445867882482310001235826437365285687534813185
                )
            )
        );
        _do(abi.encodeCall(hh.fill, (15083, 10513, 21718)));
        _do(
            abi.encodeCall(
                hh.fill, (164704, 126880, 26959946667150639834487808282715744843299463397713841631407021926477)
            )
        );
        _do(abi.encodeCall(hh.flood, (1024, 18323)));
        _do(abi.encodeCall(hh.flood, (9223, 1439227054523841079365431055196170162176113472833037920795000222465280)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    115792089237316195423570985008687907853269984665640564039457584007913129639935,
                    645812142663187795371381197172479,
                    0
                )
            )
        );
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    494491842443907754774497607841233662457692,
                    115792089237316195423570985008687907853269984665640564039457584007913129639933
                )
            )
        );
        _do(abi.encodeCall(hh.flood, (29575788, 283775898397829792673)));
        _do(abi.encodeCall(hh.fill, (10558968871381586561460250167457569332261059, 105616447630768840390847574181, 67)));
        _do(abi.encodeCall(hh.advance, (9381269334218)));
        _do(abi.encodeCall(hh.advance, (209216)));
        _do(abi.encodeCall(hh.advance, (184126843762298598029783568914110515474712050488599103803121066817830585)));
        _do(abi.encodeCall(hh.advance, (1)));
        _do(abi.encodeCall(hh.fill, (212352, 1800162685, 2633356806)));
        _do(abi.encodeCall(hh.flood, (2253235472, 3389)));
        _do(abi.encodeCall(hh.advance, (6603)));
        _do(abi.encodeCall(hh.advance, (1047009)));
        _do(abi.encodeCall(hh.advance, (171105864114957861861647874945318262813)));
        _do(
            abi.encodeCall(
                hh.flood, (1729926852382, 427650336220627424612590970986336986113994847882871428049386241840864199273)
            )
        );
        _do(abi.encodeCall(hh.flood, (137596956959103740897661006017207521338258773213, 1671870274072840304721)));
        _do(abi.encodeCall(hh.advance, (376159022478163210443900211693009686969481775844577717351782929069252)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    113774882521095889,
                    9293372419570573753029393843147355970778082458422506880186261878810075,
                    917365008052063299607307495
                )
            )
        );
        _do(abi.encodeCall(hh.warp, (115792089237316195423570985008687907853269984665640564039457584007913129639934)));
        _do(abi.encodeCall(hh.advance, (490315634)));
        _do(abi.encodeCall(hh.advance, (291168)));
        _do(abi.encodeCall(hh.advance, (242048)));
        _do(abi.encodeCall(hh.warp, (422208)));
        _do(abi.encodeCall(hh.fill, (8658, 82272, 3209066582)));
        _do(abi.encodeCall(hh.advance, (11027)));
        _do(abi.encodeCall(hh.warp, (950865503665828425678037374904367248)));
        _do(abi.encodeCall(hh.advance, (173916947287080439183252968508622942425219417924505857699364)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    23133526932769343454555426647712795011590279785405317274264735968632896416530,
                    2206221339605395968218245435004036631830294951727437,
                    23427607786859412950750916
                )
            )
        );
        _do(abi.encodeCall(hh.warp, (2655595909047237388288611911195868012813812022)));
        _do(abi.encodeCall(hh.finalize, (799002503, 23382)));
        _do(abi.encodeCall(hh.warp, (65145)));
        _do(abi.encodeCall(hh.advance, (18932)));
        _do(abi.encodeCall(hh.advance, (467252749680)));
        _do(abi.encodeCall(hh.finalize, (55456, 161760)));
    }

    function _seqQueue() internal {
        _do(abi.encodeCall(hh.advance, (12450844347749349)));
        _do(abi.encodeCall(hh.advance, (10265151924791952898139259111295)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    37647053922961880544222673230123,
                    464398027236109208277027,
                    1301595221435756103878462003719708056344292327139241566264625313546818119
                )
            )
        );
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    2446310443543485948702164191119,
                    2666292763197667544805536729337629572501214259397541921067254219102801451930
                )
            )
        );
        _do(abi.encodeCall(hh.flood, (0, 276945746126530667856736777279610236116395994713096282382869769919597)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    61409,
                    8594285500125114264840502441582664310146313901534,
                    115792089237316195423570985008687907853269984665640564039457584007913129639935
                )
            )
        );
        _do(abi.encodeCall(hh.fill, (31604007, 1, 6045064049601296627781226102032648960213456039)));
        _do(abi.encodeCall(hh.advance, (2246415063360900711388791299188158307670903092730085665437972374159664199642)));
        _do(abi.encodeCall(hh.flood, (144634981216922618568634943936899142089351905, 2166597271019876)));
        _do(abi.encodeCall(hh.flood, (16876, 897)));
        _do(abi.encodeCall(hh.fill, (1000420, 7658, 6675)));
        _do(
            abi.encodeCall(
                hh.flood, (34419905804065059748107863712641196194620118, 1243469118222941704402074159190693820695)
            )
        );
        _do(abi.encodeCall(hh.advance, (3056)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    2134252066195341741294931241967128026174951880082,
                    70195539056934279872587179501183731728508518989977462308794644399332983813,
                    469293971047458034137735021033145147110937193092878006
                )
            )
        );
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    184349736485621773612794999912809515468515,
                    18162050046013244988543755693902215716084551197086508043612,
                    1
                )
            )
        );
        _do(
            abi.encodeCall(
                hh.flood, (20071, 84940940042563059712717575878290831820062496331949975096301431531425819736638)
            )
        );
        _do(abi.encodeCall(hh.flood, (675823977548099903956063858694069990970, 23093432403631505109436)));
        _do(abi.encodeCall(hh.advance, (16860855017314517269508)));
        _do(abi.encodeCall(hh.fill, (9950, 2885, 6246)));
        _do(
            abi.encodeCall(hh.advance, (115792089237316195423570985008687907853269984665640564039457584007913129639934))
        );
        _do(abi.encodeCall(hh.advance, (42980634801278488744420463052593808738)));
        _do(abi.encodeCall(hh.flood, (1267251374, 9333)));
        _do(abi.encodeCall(hh.fill, (12872, 22409, 4809)));
        _do(abi.encodeCall(hh.fill, (1000479, 1928028033, 999999995049666)));
        _do(abi.encodeCall(hh.flood, (22665, 15521)));
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    111259867967755943125846932076563025661776701803176,
                    115792089237316195423570985008687907853269984665640564039457584007913129639933
                )
            )
        );
        _do(abi.encodeCall(hh.flood, (17526, 19526)));
        _do(abi.encodeCall(hh.flood, (110477948817433041530820843, 70914112157754705920139101634814217663810756)));
        _do(abi.encodeCall(hh.fill, (13248, 4722366482869645213694, 4814)));
        _do(abi.encodeCall(hh.advance, (10378)));
        _do(
            abi.encodeCall(
                hh.flood, (99549952169882010599435853949828594102264488865103214665797423303073909171775, 18727)
            )
        );
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    115792089237316195423570985008687907853269984665640564039457584007913129639935,
                    64548333688652192749234060168
                )
            )
        );
        _do(abi.encodeCall(hh.flood, (2394519206730044437821452979566244500612557768672, 34697370763989309855061440)));
        _do(
            abi.encodeCall(
                hh.flood, (76022627602208157115006038925428331711754817516406054523898595700623933814893, 9521)
            )
        );
        _do(
            abi.encodeCall(
                hh.fill,
                (14933569680918868245795716934520350967493, 286216168102869596569195, 651216755208145088792686275)
            )
        );
        _do(abi.encodeCall(hh.advance, (800000001)));
        _do(abi.encodeCall(hh.advance, (1439227054523841079365431055196170162176113472833037920795000223106885)));
        _do(abi.encodeCall(hh.flood, (94564364725941477563008967907215837719976456, 29748488165103864300907319820933)));
        _do(abi.encodeCall(hh.flood, (4142, 10189)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    1806934999588300829790360579076460788490044812990889829874839153674679461713,
                    58,
                    1937635497492446154477146689
                )
            )
        );
        _do(abi.encodeCall(hh.advance, (15152)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    23397293594087643751252086570628473791128785069252108135081046012003731287600,
                    73786976296638206463,
                    5284
                )
            )
        );
        _do(abi.encodeCall(hh.advance, (105360913983311365925649320701020633663687611805)));
        _do(abi.encodeCall(hh.flood, (8153131590978994156887342727821165247645892863252997547301190290082762860, 2)));
        _do(abi.encodeCall(hh.flood, (7486212072260646196581622989046801235987, 13486)));
        _do(abi.encodeCall(hh.advance, (15295644359991365243836949214947599788934)));
        _do(abi.encodeCall(hh.burn, (9743062374839781807619038407888800263, 135391376)));
        _do(abi.encodeCall(hh.finalize, (13552, 16465)));
        _do(abi.encodeCall(hh.advance, (1830629305)));
        _do(
            abi.encodeCall(
                hh.burn, (1130860685, 10547361815475039436012498861290727211564454448320255155678242837641642563591)
            )
        );
        _do(abi.encodeCall(hh.advance, (2)));
        _do(
            abi.encodeCall(hh.advance, (115792089237316195423570985008687907853269984665640564039457584007913129639934))
        );
        _do(abi.encodeCall(hh.burn, (827494293119437597064061158913184687414286458840, 27961)));
        _do(abi.encodeCall(hh.burn, (1919352120593063, 225961324489286437412206011815688335192817697956745232)));
        _do(
            abi.encodeCall(
                hh.burn,
                (
                    4781189930589058521260123832844730676877216110921724662054431,
                    3836460587028497778445745021141122761029
                )
            )
        );
        _do(abi.encodeCall(hh.advance, (52531204501526684052342051331889162990611741281)));
        _do(abi.encodeCall(hh.burn, (678387287746200381337588, 1258303933043811667066396403435673285715916)));
        _do(abi.encodeCall(hh.burn, (18831305206160042292187933003464876175252262292329349513216, 1522811522)));
        _do(abi.encodeCall(hh.burn, (290896161, 16442)));
        _do(abi.encodeCall(hh.burn, (724354035384159, 85136613319854005609282329664606681387495156979047)));
        _do(abi.encodeCall(hh.burn, (2176521610244438061356635, 2057201)));
        _do(abi.encodeCall(hh.burn, (8608, 5104)));
        _do(
            abi.encodeCall(
                hh.fill,
                (
                    128584538,
                    3066529360680301622989528027322023308790268929642600294873009330,
                    631405850662268374215783947517586434419189568781880716335512866006
                )
            )
        );
        _do(abi.encodeCall(hh.burn, (2497941948, 8847341539944400050508908395068712288281)));
        _do(
            abi.encodeCall(
                hh.fill, (12657928718633592566909676475201416162864315927154288974292481135135298592202, 16773, 1829)
            )
        );
        _do(abi.encodeCall(hh.fill, (9993, 8502244512854676876623632930050, 2950)));
        _do(abi.encodeCall(hh.advance, (579330244864162879149643783563)));
        _do(abi.encodeCall(hh.fill, (142643003513368699979065184954434405468, 2619, 8551)));
        _do(abi.encodeCall(hh.advance, (9681)));
        _do(abi.encodeCall(hh.fill, (25852086766227, 1180, 146045985304563112920028051182102197509231)));
        _do(abi.encodeCall(hh.flood, (12339, 22153)));
        _do(abi.encodeCall(hh.burn, (18378, 19920)));
        _do(abi.encodeCall(hh.flood, (2708363475569013690214, 13815289258233960352286)));
        _do(
            abi.encodeCall(
                hh.flood,
                (
                    3972977204855150020496951655727244532081570,
                    327678429124594213470335005495324142139386428464529351301814755718480
                )
            )
        );
        _do(
            abi.encodeCall(
                hh.fill, (9751, 7836, 44446243180549989020157876380413672639665311604483610584058198737818974006572)
            )
        );
        _do(abi.encodeCall(hh.flood, (1800740871, 7014)));
        _do(abi.encodeCall(hh.advance, (527529653823534072611343)));
        _do(abi.encodeCall(hh.advance, (1502316057)));
        _do(abi.encodeCall(hh.advance, (0)));
        _do(abi.encodeCall(hh.burn, (26111087353617214099410749502381100198401284141631879677085515708580, 1)));
        _do(abi.encodeCall(hh.burn, (1729412123806385651, 453)));
        _do(abi.encodeCall(hh.burn, (373550006289, 188539756)));
        _do(
            abi.encodeCall(
                hh.burn,
                (
                    590105972330777004676575269285722959802006385451720246,
                    115792089237316195423570985008687907853269984665640564039457584007913129639932
                )
            )
        );
        _do(abi.encodeCall(hh.advance, (23281064563041562603)));
        _do(abi.encodeCall(hh.finalize, (3, 234126258971029714978395983159555024)));
    }
}
