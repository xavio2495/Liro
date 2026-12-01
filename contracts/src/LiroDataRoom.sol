// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title LiroDataRoom
/// @notice Access grants and an event audit log for one Liro data room.
/// @dev Only hashes, URIs and addresses live here. Ciphertext stays off chain. A grant is bound
///      to the document epoch it was issued in: registering a new epoch (membership change)
///      invalidates every older grant until the owner re-grants the members that remain.
///      Grants and the audit log say who may fetch and who did; they do not stop anyone from
///      downloading a ciphertext blob, and they cannot take back a key already unwrapped.
contract LiroDataRoom {
    struct Document {
        address uploader; // msg.sender of the latest registerDocument
        bytes32 manifestHash; // hash of the canonical signed manifest
        bytes32 bodyHash; // H(body_ct)
        bytes32 memberSetDigest; // H(sorted member set) for the current epoch
        uint64 epoch;
        bool exists;
        string uri;
    }

    struct Grant {
        uint64 epoch; // document epoch the grant was issued in
        uint64 expiry; // unix seconds, 0 = no expiry
        bool active;
    }

    address public immutable owner;

    mapping(bytes32 docId => Document) private _documents;
    mapping(bytes32 docId => mapping(address recipient => Grant)) private _grants;

    event DocumentRegistered(
        bytes32 indexed docId,
        address indexed uploader,
        bytes32 manifestHash,
        bytes32 bodyHash,
        string uri,
        bytes32 memberSetDigest,
        uint64 epoch
    );
    event GrantIssued(
        bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, string uri, uint64 epoch, uint64 expiry
    );
    event Accessed(bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, uint64 epoch);
    event Revoked(bytes32 indexed docId, address indexed recipient, uint64 epoch);

    error NotOwner();
    error UnknownDocument();
    error StaleEpoch();
    error WrongEpoch();
    error EmptyField();
    error NoGrant();
    error NoAccess();
    error BadExpiry();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Register a document at epoch 0, or move it to the next epoch (exactly +1) after a
    ///         membership change.
    /// @dev The record keeps msg.sender as the uploader and the signed manifest's hash. Only the
    ///      owner can call this, so a co-recipient cannot register a manifest they re-signed.
    ///      Readers check the envelope against `getDocument`, not against what the envelope claims.
    function registerDocument(
        bytes32 docId,
        bytes32 manifestHash,
        bytes32 bodyHash,
        string calldata uri,
        bytes32 memberSetDigest,
        uint64 epoch
    ) external onlyOwner {
        if (docId == 0 || manifestHash == 0 || bodyHash == 0 || memberSetDigest == 0 || bytes(uri).length == 0) {
            revert EmptyField();
        }
        Document storage d = _documents[docId];
        if (d.exists) {
            if (epoch <= d.epoch) revert StaleEpoch();
            // exactly one step per rotation: a jump (up to uint64 max) would freeze the document
            if (epoch != d.epoch + 1) revert WrongEpoch();
        } else if (epoch != 0) {
            revert WrongEpoch();
        }
        d.uploader = msg.sender;
        d.manifestHash = manifestHash;
        d.bodyHash = bodyHash;
        d.memberSetDigest = memberSetDigest;
        d.epoch = epoch;
        d.exists = true;
        d.uri = uri;
        emit DocumentRegistered(docId, msg.sender, manifestHash, bodyHash, uri, memberSetDigest, epoch);
    }

    /// @notice Grant access to `recipients` for the document's current epoch.
    /// @param expiry unix seconds after which the grant lapses, 0 for none.
    function grant(bytes32 docId, address[] calldata recipients, uint64 expiry) external onlyOwner {
        Document storage d = _documents[docId];
        if (!d.exists) revert UnknownDocument();
        if (recipients.length == 0) revert EmptyField();
        if (expiry != 0 && expiry <= block.timestamp) revert BadExpiry();
        for (uint256 i = 0; i < recipients.length; i++) {
            address r = recipients[i];
            if (r == address(0)) revert EmptyField();
            _grants[docId][r] = Grant({epoch: d.epoch, expiry: expiry, active: true});
            emit GrantIssued(docId, r, d.bodyHash, d.uri, d.epoch, expiry);
        }
    }

    function revoke(bytes32 docId, address recipient) external onlyOwner {
        Grant storage g = _grants[docId][recipient];
        if (!g.active) revert NoGrant();
        g.active = false;
        emit Revoked(docId, recipient, g.epoch);
    }

    /// @notice Log that the caller fetched the document. Reverts without a live grant.
    function recordAccess(bytes32 docId) external {
        if (!hasAccess(docId, msg.sender)) revert NoAccess();
        Document storage d = _documents[docId];
        emit Accessed(docId, msg.sender, d.bodyHash, d.epoch);
    }

    function hasAccess(bytes32 docId, address who) public view returns (bool) {
        Document storage d = _documents[docId];
        Grant storage g = _grants[docId][who];
        return d.exists && g.active && g.epoch == d.epoch && (g.expiry == 0 || block.timestamp <= g.expiry);
    }

    function getDocument(bytes32 docId)
        external
        view
        returns (
            address uploader,
            bytes32 manifestHash,
            bytes32 bodyHash,
            string memory uri,
            bytes32 memberSetDigest,
            uint64 epoch
        )
    {
        Document storage d = _documents[docId];
        if (!d.exists) revert UnknownDocument();
        return (d.uploader, d.manifestHash, d.bodyHash, d.uri, d.memberSetDigest, d.epoch);
    }

    /// @notice The stored grant, with `active` true only while it is live, as `hasAccess` sees it
    ///         (right epoch, not revoked, not expired).
    function getGrant(bytes32 docId, address who) external view returns (Grant memory g) {
        g = _grants[docId][who];
        g.active = hasAccess(docId, who);
    }
}
