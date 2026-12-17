// SPDX-License-Identifier: BUSL-1.1
pragma solidity >=0.8.0;

library Types {
	struct OptionSeries {
		uint64 expiration;
		uint128 strike;
		bool isPut;
		address underlying;
		address strikeAsset;
		address collateral;
	}
	struct Order {
		OptionSeries optionSeries;
		uint256 amount;
		uint256 price;
		uint256 orderExpiry;
		address counterparty; // buyer for writes, seller for buybacks
		address seriesAddress;
		bool isBuyback; // true = buyback order, false = write order
	}
	struct PhysicalOrder {
		OptionSeries optionSeries;
		uint256 amount;
		uint256 price;
		uint256 orderExpiry;
		address counterparty; // buyer for writes, seller for buybacks
		address seriesAddress;
		bool isBuyback; // true = buyback order, false = write order
		address premiumToken; // must be primaryAsset or secondaryAsset
	}
	// Rysk RFQ quote — signed by the maker (the trader requesting the trade).
	// In this protocol's convention the MAKER initiates the trade (sells when
	// isTakerBuy=true, buys when false); the TAKER is the LP-side responder
	// who signs the confirmation acknowledging the quote. The physical handler
	// accepts the premium token as an unsigned payload field (not covered by
	// either signature) so signatures interop with the broader Rysk RFQ tooling.
	struct RFQQuote {
		address assetAddress;
		uint256 chainId;
		bool isPut;
		uint256 strike;
		uint64 expiry;
		address maker;
		uint64 nonce;
		uint256 price;       // price per option in e18
		uint256 quantity;    // quantity in e18
		bool isTakerBuy;
		uint64 validUntil;
		address usd;
		address collateralAsset;
	}
	// Rysk RFQ confirmation — `taker` is the liquidity pool; signed on its behalf
	// by a handler-whitelisted RFQ signer (passed as the `rfqSigner` argument to
	// `executeRFQOrder`, alongside its signature over the confirmation digest).
	struct RFQConfirmation {
		address maker;
		address assetAddress;
		uint256 chainId;
		uint64 expiry;
		bool isPut;
		uint64 nonce;
		uint256 price;       // price per option in e18
		uint256 quantity;    // quantity in e18
		uint64 quoteNonce;
		bytes quoteSignature;
		uint256 strike;
		address taker;
		bool isTakerBuy;
		address usd;
		address collateralAsset;
		uint256 collateralAmount;
		uint256 gasFee;
		// Unsigned transport field: carried in the struct to mirror the backend's
		// confirmation object but NOT part of RFQ_CONFIRMATION_TYPEHASH — the digest
		// builder skips it, so existing confirmation signatures stay valid. Validated
		// on-chain against the pool's primary/secondary assets.
		address premiumAsset;
	}
}
