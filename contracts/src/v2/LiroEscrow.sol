// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title LiroEscrow
/// @notice Payment-gated access: a payer pays an offer into escrow, the payee delivers access off chain and is paid, or
///         the payer is refunded when nothing is delivered by a deadline.
/// @dev The contract knows nothing about rooms, documents, members, cards or keys. Its only opaque inputs are
///      `termsHash` (the hash of the signed listing), `reqCommit` (a salted commitment to the member the payer names
///      off chain) and `deliveryRef` (the payee's evidence of delivery, recorded in an event). Money moves by pull
///      payments only. There is no owner, no pause, no fee and no upgrade. The one privileged address, `tokenAdmin`
///      (a LiroCouncil in production), can only change which tokens are accepted, and additions wait for `tokenDelay`.
///
///      Not proven on chain: that a delivered document opens. See the specification for what that means.
contract LiroEscrow {
    // ------------------------------------------------------------------ types

    enum State {
        None,
        Paid,
        Delivered,
        Claimable,
        Disputed,
        Closed
    }

    /// @dev why an order closed, for the `Closed` event
    enum Reason {
        Claimed,
        Refunded,
        Declined,
        Resolved,
        Split
    }

    struct Offer {
        address payee; // 160
        bool open; // 8
        uint24 deliverWindow; // seconds the payee has to deliver
        uint24 confirmWindow; // seconds the payer has to confirm or dispute
        uint24 disputeWindow; // seconds an arbiter has; after that anyone may split
        address token; // address(0) = native QOR
        uint96 price;
        address arbiter; // 0 = none
        bytes32 termsHash;
    }

    struct Order {
        address payer;
        uint40 paidAt;
        uint40 deliverBy;
        State state;
        uint96 amount;
        uint40 deliveredAt;
        uint40 disputedAt;
        uint32 offerIx; // index + 1 into `offers`
        bytes32 reqCommit;
    }

    struct TokenCfg {
        bool allowed;
        uint96 minPrice;
        uint96 arbiterFloor; // an offer at or above this price must name an arbiter
    }

    struct TokenProposal {
        uint64 eta; // 0 = none
        uint96 minPrice;
        uint96 arbiterFloor;
    }

    // ------------------------------------------------------------------ constants and immutables

    uint256 public constant MIN_DELIVER_WINDOW = 1 hours;
    uint256 public constant MAX_DELIVER_WINDOW = 30 days;
    uint256 public constant MIN_CONFIRM_WINDOW = 1 days;
    uint256 public constant MAX_CONFIRM_WINDOW = 14 days;
    uint256 public constant MIN_DISPUTE_WINDOW = 1 days;
    uint256 public constant MAX_DISPUTE_WINDOW = 60 days;
    uint256 public constant MIN_TOKEN_DELAY = 1 hours;

    /// @notice The only privileged address: it manages the accepted tokens and nothing else.
    address public immutable tokenAdmin;
    /// @notice How long a proposed token (or changed limits) waits before anyone may activate it.
    uint64 public immutable tokenDelay;
    /// @notice A native price must be a multiple of this (the chain's smallest unit of QOR in wei).
    uint256 public immutable nativeQuantum;

    // ------------------------------------------------------------------ storage

    mapping(uint32 ix => Offer) private offers; // index starts at 1
    mapping(bytes32 offerId => uint32 ix) private offerIx;
    uint32 public offerCount;
    mapping(bytes32 orderId => Order) private orders;
    /// @notice Pull payments: what each account may withdraw, per token (address(0) = native).
    mapping(address token => mapping(address account => uint256)) public creditOf;
    mapping(address token => TokenCfg) public tokenConfig;
    mapping(address token => TokenProposal) public tokenProposal;
    uint256 private locked = 1;

    // ------------------------------------------------------------------ events

    event OfferCreated(
        bytes32 indexed offerId,
        address indexed payee,
        address token,
        uint96 price,
        address arbiter,
        uint24 deliverWindow,
        uint24 confirmWindow,
        uint24 disputeWindow,
        bytes32 termsHash
    );
    event OfferClosed(bytes32 indexed offerId);
    event OrderPaid(bytes32 indexed orderId, bytes32 indexed offerId, address indexed payer, uint96 amount);
    event OrderDelivered(bytes32 indexed orderId, bytes32 deliveryRef);
    event OrderConfirmed(bytes32 indexed orderId);
    event OrderDisputed(bytes32 indexed orderId);
    event OrderClosed(bytes32 indexed orderId, Reason reason, uint96 toPayer, uint96 toPayee);
    event Withdrawn(address indexed token, address indexed account, address to, uint256 amount);
    event TokenProposed(address indexed token, uint96 minPrice, uint96 arbiterFloor, uint64 eta);
    event TokenActivated(address indexed token, uint96 minPrice, uint96 arbiterFloor);
    event TokenProposalCancelled(address indexed token);
    event TokenRemoved(address indexed token);

    // ------------------------------------------------------------------ errors

    error NotAuthorized();
    error UnknownOffer();
    error UnknownOrder();
    error OfferExists();
    error OfferNotOpen();
    error OrderExists();
    error BadState();
    error TooEarly();
    error TooLate();
    error TokenNotAllowed();
    error BadPrice();
    error BadWindow();
    error ArbiterRequired();
    error BadArbiter();
    error WrongValue();
    error ValueNotAllowed();
    error FeeOnTransfer();
    error TransferFailed();
    error NothingToWithdraw();
    error BadBps();
    error EmptyField();
    error NoProposal();
    error Reentrancy();

    modifier nonReentrant() {
        if (locked != 1) revert Reentrancy();
        locked = 2;
        _;
        locked = 1;
    }

    modifier onlyTokenAdmin() {
        if (msg.sender != tokenAdmin) revert NotAuthorized();
        _;
    }

    constructor(
        address tokenAdmin_,
        uint64 tokenDelay_,
        uint256 nativeQuantum_,
        uint96 nativeMinPrice,
        uint96 nativeArbiterFloor
    ) {
        if (tokenAdmin_ == address(0) || tokenDelay_ < MIN_TOKEN_DELAY || nativeQuantum_ == 0) {
            revert BadWindow();
        }
        tokenAdmin = tokenAdmin_;
        tokenDelay = tokenDelay_;
        nativeQuantum = nativeQuantum_;
        tokenConfig[address(0)] = TokenCfg(true, nativeMinPrice, nativeArbiterFloor);
        emit TokenActivated(address(0), nativeMinPrice, nativeArbiterFloor);
    }

    // ------------------------------------------------------------------ offers

    /// @notice Create an offer. The caller becomes the payee. Terms never change afterwards (the offer can only be
    ///         closed to new orders). `termsHash` is the hash of the signed listing the payer is shown.
    function createOffer(
        bytes32 salt,
        address token,
        uint96 price,
        address arbiter,
        uint24 deliverWindow,
        uint24 confirmWindow,
        uint24 disputeWindow,
        bytes32 termsHash
    ) external returns (bytes32 offerId) {
        TokenCfg memory cfg = tokenConfig[token];
        if (!cfg.allowed) revert TokenNotAllowed();
        if (price == 0 || price < cfg.minPrice) revert BadPrice();
        if (token == address(0) && price % nativeQuantum != 0) revert BadPrice();
        if (deliverWindow < MIN_DELIVER_WINDOW || deliverWindow > MAX_DELIVER_WINDOW) revert BadWindow();
        if (confirmWindow < MIN_CONFIRM_WINDOW || confirmWindow > MAX_CONFIRM_WINDOW) revert BadWindow();
        if (disputeWindow < MIN_DISPUTE_WINDOW || disputeWindow > MAX_DISPUTE_WINDOW) revert BadWindow();
        if (arbiter == msg.sender) revert BadArbiter();
        if (arbiter == address(0) && price >= cfg.arbiterFloor) revert ArbiterRequired();
        if (termsHash == 0) revert EmptyField();

        offerId = keccak256(abi.encode(block.chainid, address(this), msg.sender, salt));
        if (offerIx[offerId] != 0) revert OfferExists();
        uint32 ix = ++offerCount;
        offerIx[offerId] = ix;
        offers[ix] =
            Offer(msg.sender, true, deliverWindow, confirmWindow, disputeWindow, token, price, arbiter, termsHash);
        emit OfferCreated(
            offerId, msg.sender, token, price, arbiter, deliverWindow, confirmWindow, disputeWindow, termsHash
        );
    }

    /// @notice Stop taking new orders. Existing orders are untouched.
    function closeOffer(bytes32 offerId) external {
        uint32 ix = offerIx[offerId];
        if (ix == 0) revert UnknownOffer();
        Offer storage o = offers[ix];
        if (msg.sender != o.payee) revert NotAuthorized();
        if (!o.open) revert BadState();
        o.open = false;
        emit OfferClosed(offerId);
    }

    // ------------------------------------------------------------------ orders

    /// @notice Pay an offer into escrow. `reqCommit` is a salted commitment to the member the payer names off chain;
    ///         the contract keeps it opaque. Native offers: send exactly the price. Token offers: approve first.
    function pay(bytes32 offerId, bytes32 reqCommit) external payable nonReentrant returns (bytes32 orderId) {
        uint32 ix = offerIx[offerId];
        if (ix == 0) revert UnknownOffer();
        Offer memory o = offers[ix];
        if (!o.open) revert OfferNotOpen();
        if (!tokenConfig[o.token].allowed) revert TokenNotAllowed();
        if (reqCommit == 0) revert EmptyField();
        orderId = keccak256(abi.encode(offerId, msg.sender, reqCommit));
        Order storage od = orders[orderId];
        if (od.state != State.None) revert OrderExists();

        if (o.token == address(0)) {
            if (msg.value != o.price) revert WrongValue();
        } else if (msg.value != 0) {
            revert ValueNotAllowed();
        }

        // the money moves first (the lock is held), so no hook on the token can see an order that is not yet funded
        if (o.token != address(0)) {
            uint256 before = _balanceOf(o.token, address(this));
            _safeTransferFrom(o.token, msg.sender, address(this), o.price);
            if (_balanceOf(o.token, address(this)) - before != o.price) revert FeeOnTransfer();
        }

        od.payer = msg.sender;
        od.paidAt = uint40(block.timestamp);
        od.deliverBy = uint40(block.timestamp + o.deliverWindow);
        od.state = State.Paid;
        od.amount = o.price;
        od.offerIx = ix;
        od.reqCommit = reqCommit;
        emit OrderPaid(orderId, offerId, msg.sender, o.price);
    }

    /// @notice The payee says access was delivered (recording `deliveryRef`, normally the new manifest hash). Starts the
    ///         confirmation window. Only before the delivery deadline.
    function markDelivered(bytes32 orderId, bytes32 deliveryRef) external {
        Order storage od = _order(orderId);
        if (msg.sender != offers[od.offerIx].payee) revert NotAuthorized();
        if (od.state != State.Paid) revert BadState();
        if (block.timestamp > od.deliverBy) revert TooLate();
        od.state = State.Delivered;
        od.deliveredAt = uint40(block.timestamp);
        emit OrderDelivered(orderId, deliveryRef);
    }

    /// @notice The payer confirms: the order can be claimed at once.
    function confirm(bytes32 orderId) external {
        Order storage od = _order(orderId);
        if (msg.sender != od.payer) revert NotAuthorized();
        if (od.state != State.Delivered) revert BadState();
        od.state = State.Claimable;
        emit OrderConfirmed(orderId);
    }

    /// @notice The payer says it does not open. Only inside the confirmation window.
    function dispute(bytes32 orderId) external {
        Order storage od = _order(orderId);
        if (msg.sender != od.payer) revert NotAuthorized();
        if (od.state != State.Delivered) revert BadState();
        if (block.timestamp >= uint256(od.deliveredAt) + offers[od.offerIx].confirmWindow) revert TooLate();
        od.state = State.Disputed;
        od.disputedAt = uint40(block.timestamp);
        emit OrderDisputed(orderId);
    }

    /// @notice The payee collects: after the payer's confirmation, or once the confirmation window has passed without a
    ///         dispute. Credits the payee; `withdraw` pays out.
    function claim(bytes32 orderId) external {
        Order storage od = _order(orderId);
        Offer storage o = offers[od.offerIx];
        if (msg.sender != o.payee) revert NotAuthorized();
        if (od.state == State.Delivered) {
            if (block.timestamp < uint256(od.deliveredAt) + o.confirmWindow) revert TooEarly();
        } else if (od.state != State.Claimable) {
            revert BadState();
        }
        _close(orderId, od, o.token, o.payee, 0, od.amount, Reason.Claimed);
    }

    /// @notice Anyone may refund an order that was not delivered by its deadline: the payer is credited in full.
    function refund(bytes32 orderId) external {
        Order storage od = _order(orderId);
        if (od.state != State.Paid) revert BadState();
        if (block.timestamp <= od.deliverBy) revert TooEarly();
        Offer storage o = offers[od.offerIx];
        _close(orderId, od, o.token, o.payee, od.amount, 0, Reason.Refunded);
    }

    /// @notice The payee turns an undelivered order down: the payer is credited in full.
    function decline(bytes32 orderId) external {
        Order storage od = _order(orderId);
        Offer storage o = offers[od.offerIx];
        if (msg.sender != o.payee) revert NotAuthorized();
        if (od.state != State.Paid) revert BadState();
        _close(orderId, od, o.token, o.payee, od.amount, 0, Reason.Declined);
    }

    /// @notice The arbiter named in the offer divides a disputed order: `toPayerBps` of 10000 to the payer, the rest
    ///         to the payee. Only inside the dispute window.
    function resolve(bytes32 orderId, uint16 toPayerBps) external {
        Order storage od = _order(orderId);
        Offer storage o = offers[od.offerIx];
        if (o.arbiter == address(0) || msg.sender != o.arbiter) revert NotAuthorized();
        if (od.state != State.Disputed) revert BadState();
        if (block.timestamp >= uint256(od.disputedAt) + o.disputeWindow) revert TooLate();
        if (toPayerBps > 10_000) revert BadBps();
        uint96 toPayer = uint96((uint256(od.amount) * toPayerBps) / 10_000);
        _close(orderId, od, o.token, o.payee, toPayer, od.amount - toPayer, Reason.Resolved);
    }

    /// @notice Once the dispute window has passed, anyone divides a disputed order in half (an odd unit goes to the
    ///         payer). It is what happens when there is no arbiter, or the arbiter did not act.
    function settleSplit(bytes32 orderId) external {
        Order storage od = _order(orderId);
        Offer storage o = offers[od.offerIx];
        if (od.state != State.Disputed) revert BadState();
        if (block.timestamp < uint256(od.disputedAt) + o.disputeWindow) revert TooEarly();
        uint96 toPayee = od.amount / 2;
        _close(orderId, od, o.token, o.payee, od.amount - toPayee, toPayee, Reason.Split);
    }

    /// @notice Pay out the caller's whole credit in `token` to `to`.
    function withdraw(address token, address to) external nonReentrant {
        if (to == address(0)) revert EmptyField();
        uint256 amount = creditOf[token][msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        creditOf[token][msg.sender] = 0;
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, to, amount);
        }
        emit Withdrawn(token, msg.sender, to, amount);
    }

    // ------------------------------------------------------------------ token list (a council, with a delay)

    /// @notice Propose accepting `token` (or changing the limits of one already accepted). Active after `tokenDelay`.
    function proposeToken(address token, uint96 minPrice, uint96 arbiterFloor) external onlyTokenAdmin {
        if (arbiterFloor == 0) revert BadPrice(); // an arbiter-free offer needs a price below the floor
        uint64 eta = uint64(block.timestamp) + tokenDelay;
        tokenProposal[token] = TokenProposal(eta, minPrice, arbiterFloor);
        emit TokenProposed(token, minPrice, arbiterFloor, eta);
    }

    /// @notice Anyone may activate a proposal once its delay has passed.
    function activateToken(address token) external {
        TokenProposal memory p = tokenProposal[token];
        if (p.eta == 0) revert NoProposal();
        if (block.timestamp < p.eta) revert TooEarly();
        delete tokenProposal[token];
        tokenConfig[token] = TokenCfg(true, p.minPrice, p.arbiterFloor);
        emit TokenActivated(token, p.minPrice, p.arbiterFloor);
    }

    function cancelTokenProposal(address token) external onlyTokenAdmin {
        if (tokenProposal[token].eta == 0) revert NoProposal();
        delete tokenProposal[token];
        emit TokenProposalCancelled(token);
    }

    /// @notice Stop accepting a token for new offers and new orders at once. Orders already paid still settle.
    function removeToken(address token) external onlyTokenAdmin {
        if (!tokenConfig[token].allowed) revert TokenNotAllowed();
        tokenConfig[token].allowed = false;
        // a proposal still waiting would switch the token back on when its delay ends: the removal must stand
        if (tokenProposal[token].eta != 0) {
            delete tokenProposal[token];
            emit TokenProposalCancelled(token);
        }
        emit TokenRemoved(token);
    }

    // ------------------------------------------------------------------ views

    function offerIdOf(address payee, bytes32 salt) external view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), payee, salt));
    }

    function orderIdOf(bytes32 offerId, address payer, bytes32 reqCommit) external pure returns (bytes32) {
        return keccak256(abi.encode(offerId, payer, reqCommit));
    }

    function offer(bytes32 offerId) external view returns (Offer memory) {
        uint32 ix = offerIx[offerId];
        if (ix == 0) revert UnknownOffer();
        return offers[ix];
    }

    /// @notice An order and the terms of the offer it paid.
    function order(bytes32 orderId) external view returns (Order memory od, Offer memory o) {
        od = orders[orderId];
        if (od.state == State.None) revert UnknownOrder();
        o = offers[od.offerIx];
    }

    // ------------------------------------------------------------------ internals

    function _order(bytes32 orderId) private view returns (Order storage od) {
        od = orders[orderId];
        if (od.state == State.None) revert UnknownOrder();
    }

    function _close(
        bytes32 orderId,
        Order storage od,
        address token,
        address payee,
        uint96 toPayer,
        uint96 toPayee,
        Reason reason
    ) private {
        od.state = State.Closed;
        if (toPayer != 0) creditOf[token][od.payer] += toPayer;
        if (toPayee != 0) creditOf[token][payee] += toPayee;
        emit OrderClosed(orderId, reason, toPayer, toPayee);
    }

    function _balanceOf(address token, address who) private view returns (uint256 b) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, who));
        if (!ok || ret.length < 32) revert TransferFailed();
        b = abi.decode(ret, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
