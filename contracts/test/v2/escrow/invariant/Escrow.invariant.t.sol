// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";
import {MockToken} from "../helpers/Mocks.sol";

/// A ghost model of every order and every balance, driven by random calls from many accounts at random times. After each
/// run the escrow must agree with the model: money is conserved, every credit is what the rules say, no order leaves
/// its end state, and nobody did anything their role does not allow.
contract EscrowHandler is Test {
    LiroEscrow public escrow;
    MockToken public usdc;
    address public admin;
    address public arbiter;
    address[2] public payers;
    address[2] public payees;
    address[3] public outsiders;

    bytes32[4] public offerIds; // native no arbiter, native arbiter, token no arbiter, token arbiter
    address[4] public offerPayee;
    address[4] public offerToken;
    uint96[4] public offerPrice;
    bool[4] public offerHasArbiter;
    bool[4] public offerOpen;

    struct Ghost {
        bytes32 id;
        uint8 offer;
        address payer;
        uint96 amount;
        uint8 state; // mirrors LiroEscrow.State
        uint256 paidAt;
        uint256 deliveredAt;
        uint256 disputedAt;
    }

    Ghost[] public orders;
    uint256 public nonce;
    uint256 public clock;

    // value model, per token (0 = native, 1 = usdc)
    uint256[2] public deposited;
    uint256[2] public donated;
    uint256[2] public paidOut;
    mapping(uint256 => mapping(address => uint256)) public ghostCredit;

    // calls that succeeded although the model says they must not
    uint256 public roleViolations;
    uint256 public stateViolations;
    uint256 public lastStateCode; // which check fired last
    bytes4 public lastRevert;
    uint256 public dbgBalance;
    uint256 public dbgToken;
    uint256 public dbgOffer;
    uint256 public dbgReasonLen;

    function _sv(uint256 code) internal {
        ++stateViolations;
        lastStateCode = code;
    }

    uint256 public timeViolations;
    uint256 public successes;
    uint256[11] public hits; // per action: pay, deliver, confirm, dispute, claim, refund, decline, resolve, split, withdraw, closeOffer

    uint8 constant NONE = 0;
    uint8 constant PAID = 1;
    uint8 constant DELIVERED = 2;
    uint8 constant CLAIMABLE = 3;
    uint8 constant DISPUTED = 4;
    uint8 constant CLOSED = 5;

    constructor(LiroEscrow e, MockToken t, address admin_, address arbiter_, uint256 startTime) {
        escrow = e;
        usdc = t;
        admin = admin_;
        arbiter = arbiter_;
        clock = startTime;
        payers = [makeAddr("h-payer-0"), makeAddr("h-payer-1")];
        payees = [makeAddr("h-payee-0"), makeAddr("h-payee-1")];
        outsiders = [makeAddr("h-out-0"), makeAddr("h-out-1"), makeAddr("h-out-2")];
        for (uint256 i; i < 2; ++i) {
            vm.deal(payers[i], 1_000_000 ether);
            usdc.mint(payers[i], 1_000_000_000_000);
            vm.prank(payers[i]);
            usdc.approve(address(e), type(uint256).max);
        }
        // value that was forced in (a selfdestruct, a coinbase reward) and is owed to nobody
        vm.deal(address(e), address(e).balance + 3 ether);
        donated[0] = 3 ether;
        _makeOffer(0, payees[0], address(0), 5 ether, address(0));
        _makeOffer(1, payees[1], address(0), 20 ether, arbiter_);
        _makeOffer(2, payees[0], address(t), 5_000_000, address(0));
        _makeOffer(3, payees[1], address(t), 600_000_000, arbiter_);
    }

    function _makeOffer(uint256 i, address by, address token, uint96 price, address arb) internal {
        vm.prank(by);
        offerIds[i] = escrow.createOffer(
            bytes32(i + 1), token, price, arb, 1 days, 2 days, 7 days, keccak256(abi.encode("listing", i))
        );
        offerPayee[i] = by;
        offerToken[i] = token;
        offerPrice[i] = price;
        offerHasArbiter[i] = arb != address(0);
        offerOpen[i] = true;
    }

    function ordersLength() external view returns (uint256) {
        return orders.length;
    }

    function tokenIx(address token) internal pure returns (uint256) {
        return token == address(0) ? 0 : 1;
    }

    function actors() public view returns (address[7] memory a) {
        a = [payers[0], payers[1], payees[0], payees[1], outsiders[0], outsiders[1], outsiders[2]];
    }

    function _who(uint256 seed) internal view returns (address) {
        return actors()[seed % 7];
    }

    // ---------------------------------------------------------------- choosing what to try

    /// an order in the wanted state if there is one (so the run reaches deep states), else any order
    function _pick(uint256 seed, uint8 want) internal view returns (Ghost storage) {
        uint256 n = orders.length;
        for (uint256 k; k < n; ++k) {
            Ghost storage g = orders[(seed + k) % n];
            if (g.state == want) return g;
        }
        return orders[seed % n];
    }

    /// the right caller five times in six, a random account otherwise (the refusal paths are part of the run)
    function _caller(uint256 seed, address right) internal view returns (address) {
        return seed % 6 == 0 ? _who(seed / 6) : right;
    }

    // ---------------------------------------------------------------- actions

    function warp(uint256 dt) external {
        // the moments that matter: just before and after each window
        uint256[8] memory steps = [uint256(1), 1 hours, 1 days, 1 days + 1, 2 days, 2 days + 1, 7 days, 7 days + 1];
        dt = dt % 3 == 0 ? bound(dt, 0, 10 days) : steps[dt % 8];
        clock += dt;
        vm.warp(clock);
    }

    function pay(uint256 offerSeed, uint256 payerSeed) external {
        uint256 o = offerSeed % 4;
        address from = payers[payerSeed % 2];
        bytes32 reqCommit = keccak256(abi.encode("req", ++nonce));
        uint256 t = tokenIx(offerToken[o]);
        vm.prank(from);
        try escrow.pay{value: t == 0 ? offerPrice[o] : 0}(offerIds[o], reqCommit) returns (bytes32 id) {
            ++successes;
            ++hits[0];
            if (!offerOpen[o]) _sv(1); // a closed offer took an order
            orders.push(Ghost(id, uint8(o), from, offerPrice[o], PAID, clock, 0, 0));
            deposited[t] += offerPrice[o];
        } catch (bytes memory reason) {
            lastRevert = bytes4(reason);
            dbgBalance = from.balance;
            dbgToken = usdc.balanceOf(from);
            dbgOffer = o;
            dbgReasonLen = reason.length;
            if (offerOpen[o] && (t == 1 || from.balance >= offerPrice[o])) _sv(2); // an open offer must take an order (funds and allowance are plentiful)
        }
    }

    function deliver(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, PAID);
        address caller = _caller(whoSeed, offerPayee[g.offer]);
        vm.prank(caller);
        try escrow.markDelivered(g.id, keccak256("ref")) {
            ++successes;
            ++hits[1];
            if (caller != offerPayee[g.offer]) ++roleViolations;
            if (g.state != PAID) _sv(3);
            if (clock > g.paidAt + 1 days) ++timeViolations;
            g.state = DELIVERED;
            g.deliveredAt = clock;
        } catch {}
    }

    function confirm(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, DELIVERED);
        address caller = _caller(whoSeed, g.payer);
        vm.prank(caller);
        try escrow.confirm(g.id) {
            ++successes;
            ++hits[2];
            if (caller != g.payer) ++roleViolations;
            if (g.state != DELIVERED) _sv(4);
            g.state = CLAIMABLE;
        } catch {}
    }

    function dispute(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, DELIVERED);
        address caller = _caller(whoSeed, g.payer);
        vm.prank(caller);
        try escrow.dispute(g.id) {
            ++successes;
            ++hits[3];
            if (caller != g.payer) ++roleViolations;
            if (g.state != DELIVERED) _sv(5);
            if (clock >= g.deliveredAt + 2 days) ++timeViolations;
            g.state = DISPUTED;
            g.disputedAt = clock;
        } catch {}
    }

    function claim(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, orderSeed % 2 == 0 ? CLAIMABLE : DELIVERED);
        address caller = _caller(whoSeed, offerPayee[g.offer]);
        vm.prank(caller);
        try escrow.claim(g.id) {
            ++successes;
            ++hits[4];
            if (caller != offerPayee[g.offer]) ++roleViolations;
            if (g.state != CLAIMABLE && g.state != DELIVERED) _sv(6);
            if (g.state == DELIVERED && clock < g.deliveredAt + 2 days) ++timeViolations;
            _credit(g, 0, g.amount);
        } catch {}
    }

    function refund(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, PAID);
        vm.prank(_who(whoSeed)); // anyone
        try escrow.refund(g.id) {
            ++successes;
            ++hits[5];
            if (g.state != PAID) _sv(7);
            if (clock <= g.paidAt + 1 days) ++timeViolations;
            _credit(g, g.amount, 0);
        } catch {}
    }

    function decline(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, PAID);
        address caller = _caller(whoSeed, offerPayee[g.offer]);
        vm.prank(caller);
        try escrow.decline(g.id) {
            ++successes;
            ++hits[6];
            if (caller != offerPayee[g.offer]) ++roleViolations;
            if (g.state != PAID) _sv(8);
            _credit(g, g.amount, 0);
        } catch {}
    }

    function resolve(uint256 orderSeed, uint256 whoSeed, uint16 bps) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, DISPUTED);
        address caller = _caller(whoSeed, arbiter);
        vm.prank(caller);
        try escrow.resolve(g.id, bps) {
            ++successes;
            ++hits[7];
            if (caller != arbiter || !offerHasArbiter[g.offer]) ++roleViolations;
            if (g.state != DISPUTED) _sv(9);
            if (clock >= g.disputedAt + 7 days) ++timeViolations;
            if (bps > 10_000) _sv(10);
            uint96 toPayer = uint96((uint256(g.amount) * bps) / 10_000);
            _credit(g, toPayer, g.amount - toPayer);
        } catch {}
    }

    function split(uint256 orderSeed, uint256 whoSeed) external {
        if (orders.length == 0) return;
        Ghost storage g = _pick(orderSeed, DISPUTED);
        vm.prank(_who(whoSeed));
        try escrow.settleSplit(g.id) {
            ++successes;
            ++hits[8];
            if (g.state != DISPUTED) _sv(11);
            if (clock < g.disputedAt + 7 days) ++timeViolations;
            uint96 toPayee = g.amount / 2;
            _credit(g, g.amount - toPayee, toPayee);
        } catch {}
    }

    function withdraw(uint256 whoSeed, uint256 tokenSeed) external {
        uint256 t = tokenSeed % 2;
        address caller = _who(whoSeed);
        // find an account that is owed money
        for (uint256 k; k < 7 && ghostCredit[t][caller] == 0; ++k) {
            caller = _who(whoSeed + k + 1);
        }
        address token = t == 0 ? address(0) : address(usdc);
        uint256 owed = ghostCredit[t][caller];
        vm.prank(caller);
        try escrow.withdraw(token, caller) {
            ++successes;
            ++hits[9];
            if (owed == 0) _sv(12);
            paidOut[t] += owed;
            ghostCredit[t][caller] = 0;
        } catch {
            if (owed != 0) _sv(13); // a credit must always be payable
        }
    }

    function closeOffer(uint256 offerSeed, uint256 whoSeed) external {
        uint256 o = offerSeed % 4;
        address caller = _who(whoSeed);
        vm.prank(caller);
        try escrow.closeOffer(offerIds[o]) {
            ++successes;
            ++hits[10];
            if (caller != offerPayee[o] || !offerOpen[o]) ++roleViolations;
            offerOpen[o] = false;
        } catch {}
    }

    function _credit(Ghost storage g, uint96 toPayer, uint96 toPayee) internal {
        uint256 t = tokenIx(offerToken[g.offer]);
        ghostCredit[t][g.payer] += toPayer;
        ghostCredit[t][offerPayee[g.offer]] += toPayee;
        g.state = CLOSED;
    }
}

contract EscrowInvariantTest is StdInvariant, Test {
    LiroEscrow escrow;
    MockToken usdc;
    EscrowHandler handler;
    address tokenAdmin = makeAddr("tokenAdmin");
    address arbiter = makeAddr("arbiter");

    function setUp() public {
        uint256 start = 1_800_000_000;
        vm.warp(start);
        escrow = new LiroEscrow(tokenAdmin, 2 days, 1, 1_000, 10 ether);
        usdc = new MockToken();
        vm.prank(tokenAdmin);
        escrow.proposeToken(address(usdc), 1_000_000, 500_000_000);
        vm.warp(start + 2 days);
        escrow.activateToken(address(usdc));
        handler = new EscrowHandler(escrow, usdc, tokenAdmin, arbiter, start + 2 days);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](11);
        sel[0] = EscrowHandler.warp.selector;
        sel[1] = EscrowHandler.pay.selector;
        sel[2] = EscrowHandler.deliver.selector;
        sel[3] = EscrowHandler.confirm.selector;
        sel[4] = EscrowHandler.dispute.selector;
        sel[5] = EscrowHandler.claim.selector;
        sel[6] = EscrowHandler.refund.selector;
        sel[7] = EscrowHandler.decline.selector;
        sel[8] = EscrowHandler.resolve.selector;
        sel[9] = EscrowHandler.split.selector;
        sel[10] = EscrowHandler.withdraw.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
        // closing an offer is rarer: part of the same run, through a second selector set
        bytes4[] memory rare = new bytes4[](1);
        rare[0] = EscrowHandler.closeOffer.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: rare}));
    }

    function _tokenOf(uint256 t) internal view returns (address) {
        return t == 0 ? address(0) : address(usdc);
    }

    function _balance(uint256 t) internal view returns (uint256) {
        return t == 0 ? address(escrow).balance : usdc.balanceOf(address(escrow));
    }

    /// I1: the escrow holds exactly what is in open orders plus what is credited, plus what was thrown in as a gift
    function invariant_moneyIsConserved() public view {
        for (uint256 t; t < 2; ++t) {
            uint256 open;
            for (uint256 i; i < handler.ordersLength(); ++i) {
                (, uint8 offer,, uint96 amount, uint8 state,,,) = handler.orders(i);
                if (state != 5 && (offer < 2) == (t == 0)) open += amount;
            }
            uint256 credits;
            address[7] memory who = handler.actors();
            for (uint256 a; a < who.length; ++a) {
                credits += escrow.creditOf(_tokenOf(t), who[a]);
            }
            assertEq(_balance(t), open + credits + handler.donated(t), "balance == open orders + credits + gifts");
            assertEq(handler.deposited(t) + handler.donated(t), handler.paidOut(t) + _balance(t), "in == out + held");
        }
    }

    /// I3, I6: every credit is exactly what the rules of the model give, and the model is paid out once
    function invariant_creditsMatchTheModel() public view {
        address[7] memory who = handler.actors();
        for (uint256 t; t < 2; ++t) {
            for (uint256 a; a < who.length; ++a) {
                assertEq(escrow.creditOf(_tokenOf(t), who[a]), handler.ghostCredit(t, who[a]), "credit");
            }
        }
    }

    /// I2, I4: every order is in the state the model says, and no order was moved by a call the rules forbid
    function invariant_everyOrderIsWhereTheModelSaysAndNothingForbiddenSucceeded() public view {
        for (uint256 i; i < handler.ordersLength(); ++i) {
            (bytes32 id,,,, uint8 state,,,) = handler.orders(i);
            (LiroEscrow.Order memory od,) = escrow.order(id);
            assertEq(uint8(od.state), state, "state");
        }
        assertEq(handler.roleViolations(), 0, "a call succeeded for a caller the rules refuse");
        assertEq(
            handler.stateViolations(),
            0,
            string.concat(
                "a call succeeded from a state the rules refuse (check ",
                vm.toString(handler.lastStateCode()),
                ", revert ",
                vm.toString(handler.lastRevert()),
                " len ",
                vm.toString(handler.dbgReasonLen()),
                " offer ",
                vm.toString(handler.dbgOffer()),
                " bal ",
                vm.toString(handler.dbgBalance()),
                " tok ",
                vm.toString(handler.dbgToken()),
                ")"
            )
        );
        assertEq(handler.timeViolations(), 0, "a call succeeded outside its time window");
    }

    /// I5: an offer's terms are the ones it was created with
    function invariant_offerTermsNeverChange() public view {
        for (uint256 i; i < 4; ++i) {
            LiroEscrow.Offer memory o = escrow.offer(handler.offerIds(i));
            assertEq(o.price, handler.offerPrice(i));
            assertEq(o.payee, handler.offerPayee(i));
            assertEq(o.token, handler.offerToken(i));
            assertEq(o.arbiter != address(0), handler.offerHasArbiter(i));
            assertEq(o.open, handler.offerOpen(i));
            assertEq(o.termsHash, keccak256(abi.encode("listing", i)));
        }
    }

    function afterInvariant() public {
        emit log_named_uint("orders", handler.ordersLength());
        emit log_named_uint("successful calls", handler.successes());
        string[11] memory names = [
            "pay",
            "deliver",
            "confirm",
            "dispute",
            "claim",
            "refund",
            "decline",
            "resolve",
            "split",
            "withdraw",
            "closeOffer"
        ];
        for (uint256 i; i < 11; ++i) {
            emit log_named_uint(string.concat("  succeeded: ", names[i]), handler.hits(i));
        }
    }
}
