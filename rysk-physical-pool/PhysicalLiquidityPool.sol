// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.24;

import {Protocol} from "../Protocol.sol";

import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";

import {AccessControl} from "../libraries/AccessControl.sol";

import {ILSDAdapter} from "./adapters/ILSDAdapter.sol";
import {IPhysicalAccounting} from "./interfaces/IPhysicalAccounting.sol";
import {IPhysicalLiquidityPool} from "./interfaces/IPhysicalLiquidityPool.sol";
import {IPhysicalOptionRegistry} from "./interfaces/IPhysicalOptionRegistry.sol";
import {IAuthority} from "../interfaces/IAuthority.sol";
import {Types} from "../libraries/Types.sol";

import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/**
 *  @title Physically-settled Rysk Liquidity Pool
 *  @notice Dual-token liquidity pool for physically-settled option vaults. The pool holds a
 *          primary and a secondary deposit token; both are user-depositable. Shares are minted
 *          and redeemed at pricer-submitted per-epoch prices (one deposit price and one
 *          withdrawal price per asset), which the pricer computes off chain using a formula.
 *          Every share always carries both legs: a withdrawal covers both legs through one
 *          receipt and is paid in full on both legs at one processed epoch's two withdrawal
 *          prices. No on-chain swap.
 */
contract PhysicalLiquidityPool is IPhysicalLiquidityPool, ERC20Upgradeable, UUPSUpgradeable, AccessControl, ReentrancyGuardUpgradeable, PausableUpgradeable {
	using SafeERC20 for IERC20;

	Protocol public protocol;
	address public strikeAsset;
	address public underlyingAsset;
	address public primaryAsset;
	address public secondaryAsset;

	uint256 public collateralAllocated;
	uint256 public partitionedFunds;
	uint256 public accumulatedProtocolFees;
	uint256 public accumulatedCuratorFees;

	uint256 public secondaryCollateralAllocated;
	uint256 public partitionedFundsSecondary;
	uint256 public accumulatedProtocolFeesSecondary;
	uint256 public accumulatedCuratorFeesSecondary;

	uint256 public epoch;
	/// @notice Per-share primary-asset deposit price for epoch `e` (primary decimals).
	mapping(uint256 => uint256) public epochDepositPricePrimary;
	/// @notice Per-share secondary-asset deposit price for epoch `e` (secondary decimals).
	mapping(uint256 => uint256) public epochDepositPriceSecondary;
	/// @notice Per-share primary-asset withdrawal price for epoch `e` (primary decimals).
	mapping(uint256 => uint256) public epochWithdrawalPricePrimary;
	/// @notice Per-share secondary-asset withdrawal price for epoch `e` (secondary decimals).
	mapping(uint256 => uint256) public epochWithdrawalPriceSecondary;
	/// @notice Whether epoch `e` processed the withdrawal queue: both legs funded, both
	///         payouts partitioned and the queued shares burned.
	mapping(uint256 => bool) public epochWithdrawalsProcessed;
	mapping(uint256 => EpochData) internal _epochData;

	mapping(address => IPhysicalAccounting.DepositReceipt) public depositReceipts;
	/// @notice One in-flight withdrawal receipt per user. It covers both legs of its shares.
	mapping(address => VaultWithdrawalReceipt) public withdrawalReceipts;

	uint256 public pendingDeposits;
	/// @notice Aggregate secondary pending for the current epoch (deposit-isolated).
	uint256 public pendingDepositsSecondary;
	/// @notice Shares queued for withdrawal and not yet processed. When
	///         `executeEpochCalculation` finds enough available balance on BOTH legs to pay
	///         every queued share at the epoch's two withdrawal prices, both payouts are
	///         partitioned, the queued shares are burned, the epoch is marked processed and
	///         the counter is cleared. Otherwise the whole queue rolls forward to the next epoch.
	uint256 public pendingWithdrawals;

	/// @notice Smallest secondary deposit. `initialize` sets 100 whole secondary tokens (100 USDC
	///         for a USDC secondary), which also covers the decimal-pair floor, so an accepted
	///         deposit mints at least one share at unit pricing. The governor can change it with
	///         `setMinDeposit`.
	uint256 public minSecondaryDeposit;
	/// @notice Smallest withdrawal, in shares, whose secondary leg pays ≥1 wei at unit pricing.
	uint256 public minSecondaryWithdraw;
	mapping(address => bool) public handler;
	bool public isEpochLocked;
	mapping(address => bool) public keeper;
	uint256 public disputePeriod;
	mapping(uint256 => uint256) public epochPriceSetTimestamp;

	uint256 public optionSaleFee;
	uint256 public curatorFeeShare;

	bool public isWhitelistEnabled;
	mapping(address => bool) public whitelistedAddresses;

	/// @notice Governor-curated allowlist of LSD adapters. Each adapter converts a
	///         non-pool token (e.g. the underlying received from an ITM put settlement)
	///         into the pool's primary or secondary asset via an external staking
	///         contract. See `setLSDAdapter` and `convertViaAdapter`.
	mapping(address => bool) public lsdAdapterAllowed;

	/// @notice Which deposit legs are open. Defaults to `Both`. See `setDepositMode`.
	DepositMode public depositMode;

	/// @notice Primary-leg deposit cap in primary-asset units, 0 means no cap. A primary
	///         deposit reverts when `getAvailableBalance() + collateralAllocated +
	///         pendingDeposits + amount` would exceed it. See `setDepositCap`.
	uint256 public depositCapPrimary;
	/// @notice Secondary-leg deposit cap in secondary-asset units, 0 means no cap. A secondary
	///         deposit reverts when `getAvailableSecondary() + secondaryCollateralAllocated +
	///         pendingDepositsSecondary + amount` would exceed it. See `setDepositCap`.
	uint256 public depositCapSecondary;

	/// @notice Smallest primary deposit in primary-asset units. 0 at deploy, so any nonzero
	///         amount is accepted. The governor sets it with `setMinDeposit`.
	uint256 public minPrimaryDeposit;

	uint256 private constant MAX_BPS = 10_000;

	/// @notice Opyn `amount × strike` product is fixed-point with 16 decimals (8 + 8). Used to
	///         normalize put-collateral math from Opyn-space to the collateral asset's decimals.
	uint256 private constant OPYN_AMOUNT_STRIKE_PRODUCT_DECIMALS = 1e16;

	error LP_InvalidAmount();
	error LP_InvalidShareAmount();
	error LP_NotHandler();
	error LP_NotKeeperOrGovernor();
	error LP_EpochLocked();
	error LP_InvalidAddress();
	error LP_AssetsMustDiffer();
	error LP_DepositBelowDust();
	error LP_WithdrawBelowDust();
	error LP_AddressNotWhitelisted();
	error LP_WithdrawPending();
	error LP_NoExistingWithdrawal();
	error LP_WithdrawalNotProcessed();
	error LP_CollateralAssetInvalid();
	error LP_UnderlyingAssetInvalid();
	error LP_StrikeAssetInvalid();
	error LP_IssuanceFailed();
	error LP_InsufficientSecondary();
	error LP_InsufficientAvailable();
	error LP_InsufficientFundsForPremium();
	error LP_InsufficientSecondaryForPremium();
	error LP_SenderNotWhitelisted();
	error LP_RecipientNotWhitelisted();
	error LP_CannotUnlockPriced();
	error LP_InvalidPrice();
	error LP_PriceAlreadySet();
	error LP_EpochMustBeLocked();
	error LP_PricesNotSetYet();
	error LP_DisputePeriodExpired();
	error LP_DisputePeriodNotExpired();
	error LP_EpochNotLocked();
	error LP_EpochPricesNotSet();
	error LP_ZeroManager();
	error LP_AdapterNotAllowed();
	error LP_DepositLegClosed();
	error LP_FeeExceedsMax();
	error LP_NoPendingDeposit();
	error LP_DepositCapExceeded();

	event Withdraw(
		address indexed recipient,
		uint256 primaryAmount,
		uint256 secondaryAmount,
		uint256 shares,
		uint256 processedEpoch
	);
	event DepositPrimary(address indexed recipient, uint256 amount, uint256 epoch);
	event DepositSecondary(address indexed recipient, uint256 amount, uint256 epoch);
	event Redeem(address indexed recipient, uint256 amount, uint256 epoch);
	event InitiateWithdraw(address indexed recipient, uint256 shares, uint256 epoch);
	event WriteOption(address indexed series, uint256 amount, uint256 premium, uint256 escrow, address indexed buyer);
	event EpochLocked();
	event EpochUnlocked();
	event OptionFeeCollected(address indexed series, uint256 totalFee, uint256 curatorShare, uint256 protocolShare);
	event BuybackOption(
		address indexed series,
		uint256 amount,
		uint256 premium,
		uint256 collateralReturned,
		address indexed seller
	);
	event EpochExecuted(uint256 epoch);
	event EpochPriceSet(
		uint256 indexed epoch,
		uint256 depositPricePrimary,
		uint256 depositPriceSecondary,
		uint256 withdrawalPricePrimary,
		uint256 withdrawalPriceSecondary
	);
	event EpochPriceDisputed(
		uint256 indexed epoch,
		uint256 depositPricePrimary,
		uint256 depositPriceSecondary,
		uint256 withdrawalPricePrimary,
		uint256 withdrawalPriceSecondary
	);
	event DisputePeriodUpdated(uint256 newDisputePeriod);
	event OptionSaleFeeUpdated(uint256 newFee);
	event CuratorFeeShareUpdated(uint256 newShare);
	event HandlerUpdated(address indexed handler, bool authorized);
	event KeeperUpdated(address indexed keeper, bool authorized);
	event WhitelistEnabled(bool enabled);
	event AddressWhitelisted(address indexed account, bool whitelisted);
	event ProtocolFeesWithdrawn(address indexed recipient, uint256 amount, address indexed token);
	event CuratorFeesWithdrawn(address indexed recipient, uint256 amount, address indexed token);
	event SettleVault(
		address indexed series,
		address indexed tokenReturned,
		uint256 collateralReturned,
		uint256 collateralLost,
		address closer,
		uint256 vaultId
	);
	event LSDAdapterUpdated(address indexed adapter, bool allowed);
	event DepositModeUpdated(DepositMode mode);
	event DepositCapUpdated(uint256 cap, bool isPrimary);
	event MinDepositUpdated(uint256 min, bool isPrimary);
	event DepositCancelled(address indexed depositor, uint256 amountPrimary, uint256 amountSecondary, uint256 epoch);

	modifier onlyHandler() {
		if (!handler[msg.sender]) revert LP_NotHandler();
		_;
	}

	modifier epochNotLocked() {
		if (isEpochLocked) revert LP_EpochLocked();
		_;
	}

	modifier isKeeperOrGovernor() {
		if (!keeper[msg.sender] && msg.sender != authority.governor()) revert LP_NotKeeperOrGovernor();
		_;
	}

	/// @custom:oz-upgrades-unsafe-allow constructor
	constructor() {
		_disableInitializers();
	}

	function initialize(
		address _protocol,
		address _strikeAsset,
		address _underlyingAsset,
		address _primaryAsset,
		address _secondaryAsset,
		string memory _name,
		string memory _symbol,
		address _authority,
		bool _whitelistEnabled
	) external initializer {
		__ERC20_init(_name, _symbol);
		__UUPSUpgradeable_init();
		__ReentrancyGuard_init();
		__Pausable_init();
		__AccessControl_init(IAuthority(_authority));

		if (
			_protocol == address(0) ||
			_strikeAsset == address(0) ||
			_underlyingAsset == address(0) ||
			_primaryAsset == address(0) ||
			_secondaryAsset == address(0)
		) {
			revert LP_InvalidAddress();
		}
		if (_primaryAsset == _secondaryAsset) {
			revert LP_AssetsMustDiffer();
		}
		strikeAsset = _strikeAsset;
		underlyingAsset = _underlyingAsset;
		primaryAsset = _primaryAsset;
		secondaryAsset = _secondaryAsset;
		protocol = Protocol(_protocol);
		uint256 primaryScale = 10 ** ERC20(_primaryAsset).decimals();
		uint256 secondaryScale = 10 ** ERC20(_secondaryAsset).decimals();
		// Epoch 0 sentinel: non-zero prices (10**decimals) for both assets so epoch-0 lookups never divide by zero.
		epochDepositPricePrimary[0] = primaryScale;
		epochDepositPriceSecondary[0] = secondaryScale;
		epochWithdrawalPricePrimary[0] = primaryScale;
		epochWithdrawalPriceSecondary[0] = secondaryScale;
		epoch++;
		// Secondary deposit minimum: 100 whole secondary tokens, which is at least the decimal-pair
		// floor 10**(s - p) for every pair. `setMinDeposit` can change it later, and the primary
		// minimum stays 0. Withdraw floor: the decimal-asymmetry guard below.
		minSecondaryDeposit  = 100 * secondaryScale;
		minSecondaryWithdraw = primaryScale > secondaryScale ? primaryScale / secondaryScale : 1;
		isWhitelistEnabled = _whitelistEnabled;
	}

	function decimals() public view override returns (uint8) {
		return ERC20(primaryAsset).decimals();
	}

	/// @notice Guardian-only protocol pause.
	function pause() external onlyGuardian {
		_pause();
	}

	/// @notice Guardian-only unpause.
	function unpause() external onlyGuardian {
		_unpause();
	}

	/// @notice Guardian toggle for `isEpochLocked`. Refuses to unlock once the current epoch has been priced.
	function lockUnlockEpoch(bool _lock) external onlyGuardian {
		// Refuse to unlock once the current epoch has been priced. The lock stops new
		// deposits, initiateWithdraw, option writes and buybacks (all gated by
		// epochNotLocked). cancelDeposit still runs while locked: on each leg it lowers
		// the pool balance and that leg's pending deposit counter by the same amount, so
		// the available balances and the withdrawal gate do not move, and execute mints
		// shares only for the deposits still pending at that time.
		if (!_lock && epochPriceSetTimestamp[epoch] != 0) {
			revert LP_CannotUnlockPriced();
		}
		isEpochLocked = _lock;
		if (_lock) {
			emit EpochLocked();
		} else {
			emit EpochUnlocked();
		}
	}

	/// @notice Set premium fee bps. Reverts `LP_FeeExceedsMax` above `MAX_BPS`.
	function setOptionSaleFee(uint256 _optionSaleFee) external onlyGovernor {
		if (_optionSaleFee > MAX_BPS) revert LP_FeeExceedsMax();
		optionSaleFee = _optionSaleFee;
		emit OptionSaleFeeUpdated(_optionSaleFee);
	}

	/// @notice Set curator's slice of total fees in bps. Reverts `LP_FeeExceedsMax` above `MAX_BPS`.
	function setCuratorFeeShare(uint256 _curatorFeeShare) external onlyGovernor {
		if (_curatorFeeShare > MAX_BPS) revert LP_FeeExceedsMax();
		curatorFeeShare = _curatorFeeShare;
		emit CuratorFeeShareUpdated(_curatorFeeShare);
	}

	/// @notice Set dispute window seconds.
	function setDisputePeriod(uint256 _disputePeriod) external onlyGovernor {
		// Dispute period is mutable even after pricing 
		// a mid-window change can extend the window when there is a real reason to dispute.
		disputePeriod = _disputePeriod;
		emit DisputePeriodUpdated(_disputePeriod);
	}

	/// @notice Toggle handler authorization.
	function changeHandler(address _handler, bool auth) external onlyGovernor {
		if (_handler == address(0)) revert LP_InvalidAddress();
		handler[_handler] = auth;
		emit HandlerUpdated(_handler, auth);
	}

	/// @notice Toggle keeper authorization.
	function setKeeper(address _keeper, bool _auth) external onlyGovernor {
		if (_keeper == address(0)) revert LP_InvalidAddress();
		keeper[_keeper] = _auth;
		emit KeeperUpdated(_keeper, _auth);
	}

	/// @notice Allowlist or revoke an `ILSDAdapter`. Governor is the trust boundary —
	///         the adapter contract is reviewed off-chain before allowlisting.
	/// @dev    This function does NOT enforce on-chain that
	///         `adapter.inputToken() != primaryAsset && adapter.inputToken() != secondaryAsset`
	///         (drain vector if violated) nor that
	///         `adapter.outputToken() == primaryAsset || adapter.outputToken() == secondaryAsset`
	///         (silent-loss vector if violated). The `ILSDAdapter` interface documents both
	///         constraints as the governor's responsibility. Governance MUST verify both
	///         tokens against the pool's primary/secondary assets before allowlisting.
	function setLSDAdapter(address adapter, bool allowed) external onlyGovernor {
		if (adapter == address(0)) revert LP_InvalidAddress();
		lsdAdapterAllowed[adapter] = allowed;
		emit LSDAdapterUpdated(adapter, allowed);
	}

	/// @notice Governor-only conversion of a non-pool token (e.g. wHYPE received from an
	///         ITM put settlement) into this pool's primary or secondary asset via an
	///         allowlisted LSD adapter. Adapter is the trust boundary; the adapter pulls
	///         `amountIn` of its `inputToken` from the pool and deposits the resulting
	///         LSD shares back to the pool.
	function convertViaAdapter(address adapter, uint256 amountIn)
		external
		onlyGovernor
		nonReentrant
		returns (uint256 amountOut)
	{
		if (!lsdAdapterAllowed[adapter]) revert LP_AdapterNotAllowed();
		if (amountIn == 0) revert LP_InvalidAmount();

		ILSDAdapter a = ILSDAdapter(adapter);
		IERC20 inToken = IERC20(a.inputToken());
		inToken.forceApprove(adapter, amountIn);
		amountOut = a.deposit(amountIn, address(this));
		inToken.forceApprove(adapter, 0);
	}

	/// @notice Keeper or governor opens deposits on both legs, the primary leg only, or the
	///         secondary leg only, or closes both legs with `None`. Only `depositPrimary` /
	///         `depositSecondary` are gated. Receipts from earlier deposits on a now-closed
	///         leg still execute, redeem and auto-redeem as usual, and withdrawals are
	///         unaffected.
	function setDepositMode(DepositMode _mode) external isKeeperOrGovernor {
		depositMode = _mode;
		emit DepositModeUpdated(_mode);
	}

	/// @notice Keeper or governor sets the deposit cap of one leg: `depositCapPrimary` when
	///         `_isPrimary` is true, `depositCapSecondary` otherwise. 0 removes the cap. It can
	///         change at any time and only gates new deposits: lowering it below the current
	///         total never touches pending deposits, receipts, shares or withdrawals.
	function setDepositCap(uint256 _cap, bool _isPrimary) external isKeeperOrGovernor {
		if (_isPrimary) depositCapPrimary = _cap;
		else depositCapSecondary = _cap;
		emit DepositCapUpdated(_cap, _isPrimary);
	}

	/// @notice Governor sets the minimum deposit of one leg, in that leg's asset units:
	///         `minPrimaryDeposit` when `_isPrimary` is true, `minSecondaryDeposit` otherwise.
	///         0 accepts any nonzero amount. It only gates new deposits, never pending deposits,
	///         receipts, shares or withdrawals.
	/// @dev   No lower bound. A deposit worth less than one share at its epoch's deposit price
	///        mints zero shares. On the secondary leg at unit pricing that is any amount below
	///        the decimal-pair floor `10**(secondaryDecimals - primaryDecimals)`. The depositor
	///        loses that dust to the pool, and other holders lose nothing.
	function setMinDeposit(uint256 _min, bool _isPrimary) external onlyGovernor {
		if (_isPrimary) minPrimaryDeposit = _min;
		else minSecondaryDeposit = _min;
		emit MinDepositUpdated(_min, _isPrimary);
	}

	/// @notice Enable or disable the deposit whitelist.
	function setWhitelistEnabled(bool _enabled) external onlyGovernor {
		isWhitelistEnabled = _enabled;
		emit WhitelistEnabled(_enabled);
	}

	/// @notice Set whitelist status for one or many addresses.
	function setWhitelistedAddress(address _address, bool _whitelisted) external onlyGovernor {
		whitelistedAddresses[_address] = _whitelisted;
		emit AddressWhitelisted(_address, _whitelisted);
	}

	/// @notice Set whitelist status for one or many addresses.
	function setWhitelistedAddresses(address[] calldata _addresses, bool _whitelisted) external onlyGovernor {
		for (uint256 i = 0; i < _addresses.length; i++) {
			whitelistedAddresses[_addresses[i]] = _whitelisted;
			emit AddressWhitelisted(_addresses[i], _whitelisted);
		}
	}

	/// @notice Pricer-only setter for the four per-epoch prices. Reverts if either deposit price
	///         is zero, the epoch is not locked, or prices are already set for this epoch.
	///         A withdrawal price may be zero: that leg then pays nothing and needs no funding.
	/// @dev    The four prices are computed off chain by the pricer using a formula; this
	///         function only validates and stores them.
	///
	///         ENCODING CONVENTION: all four prices follow the "native-token per 1 whole share"
	///         convention, where 1 whole share equals `10**primaryDecimals` raw share units
	///         (by ERC20 convention).
	///           - `_depositPricePrimary` / `_withdrawalPricePrimary`: primary-native units
	///             per 1 whole share. Sentinel: `epochDeposit/WithdrawalPricePrimary[0] =
	///             10**primaryDecimals` (set at initialize).
	///           - `_depositPriceSecondary` / `_withdrawalPriceSecondary`: secondary-native
	///             units per 1 whole share. Sentinel: `epochDeposit/WithdrawalPriceSecondary[0]
	///             = 10**secondaryDecimals` (set at initialize).
	///         See `PhysicalAccounting.amountForShares` NatSpec for how the share math
	///         consumes these values.
	function setEpochPrices(
		uint256 _depositPricePrimary,
		uint256 _depositPriceSecondary,
		uint256 _withdrawalPricePrimary,
		uint256 _withdrawalPriceSecondary
	) external onlyPricer {
		if (_depositPricePrimary == 0 || _depositPriceSecondary == 0) revert LP_InvalidPrice();
		if (!isEpochLocked) revert LP_EpochMustBeLocked();
		uint256 e = epoch;
		if (epochPriceSetTimestamp[e] != 0) revert LP_PriceAlreadySet();
		_priceEpoch(e, _depositPricePrimary, _depositPriceSecondary, _withdrawalPricePrimary, _withdrawalPriceSecondary);
		emit EpochPriceSet(e, _depositPricePrimary, _depositPriceSecondary, _withdrawalPricePrimary, _withdrawalPriceSecondary);
	}

	/// @notice Pricer overrides the four prices during the dispute window. Reverts
	///         after `disputePeriod` elapses. Same zero rules as `setEpochPrices`.
	function disputeEpochPrices(
		uint256 _depositPricePrimary,
		uint256 _depositPriceSecondary,
		uint256 _withdrawalPricePrimary,
		uint256 _withdrawalPriceSecondary
	) external onlyPricer {
		if (_depositPricePrimary == 0 || _depositPriceSecondary == 0) revert LP_InvalidPrice();
		uint256 e = epoch;
		uint256 setAt = epochPriceSetTimestamp[e];
		if (setAt == 0) revert LP_PricesNotSetYet();
		if (block.timestamp - setAt >= disputePeriod) revert LP_DisputePeriodExpired();
		_priceEpoch(e, _depositPricePrimary, _depositPriceSecondary, _withdrawalPricePrimary, _withdrawalPriceSecondary);
		emit EpochPriceDisputed(e, _depositPricePrimary, _depositPriceSecondary, _withdrawalPricePrimary, _withdrawalPriceSecondary);
	}

	function _priceEpoch(
		uint256 e,
		uint256 depositPricePrimary,
		uint256 depositPriceSecondary,
		uint256 withdrawalPricePrimary,
		uint256 withdrawalPriceSecondary
	) internal {
		epochDepositPricePrimary[e] = depositPricePrimary;
		epochDepositPriceSecondary[e] = depositPriceSecondary;
		epochWithdrawalPricePrimary[e] = withdrawalPricePrimary;
		epochWithdrawalPriceSecondary[e] = withdrawalPriceSecondary;
		epochPriceSetTimestamp[e] = block.timestamp;
	}

	/// @notice Execute the next epoch using the prices set via `setEpochPrices`.
	/// @dev Whole-queue rule: the withdrawal queue is processed only when BOTH legs can pay
	///      every queued share at this epoch's two withdrawal prices. Then both payouts are
	///      partitioned, the queued shares are burned and the epoch is flagged in
	///      `epochWithdrawalsProcessed`. If either leg is short, nothing is partitioned or
	///      burned on either leg and the whole queue rolls forward in `pendingWithdrawals`,
	///      to be paid at the FIRST subsequent epoch whose prices both legs can fund in full.
	///      One leg is never paid ahead of the other.
	function executeEpochCalculation() external whenNotPaused isKeeperOrGovernor nonReentrant {
		if (!isEpochLocked) revert LP_EpochNotLocked();
		uint256 currentEpoch = epoch;
		uint256 setAt = epochPriceSetTimestamp[currentEpoch];
		if (setAt == 0) revert LP_EpochPricesNotSet();
		uint256 dp = disputePeriod;
		if (dp > 0 && block.timestamp - setAt < dp) revert LP_DisputePeriodNotExpired();

		uint256 dpP = epochDepositPricePrimary[currentEpoch];
		uint256 dpS = epochDepositPriceSecondary[currentEpoch];
		uint256 wpP = epochWithdrawalPricePrimary[currentEpoch];
		uint256 wpS = epochWithdrawalPriceSecondary[currentEpoch];

		(
			uint256 sharesToMint,
			uint256 totalPrimaryWithdraw,
			uint256 totalSecondaryWithdraw,
			uint256 primaryAmountNeeded,
			uint256 secondaryAmountNeeded
		) = _getAccounting().executeEpochCalculation(dpP, dpS, wpP, wpS);

		// Both legs or neither: a shortfall on either leg leaves the whole queue pending so
		// it is paid in full, on both legs, at the first epoch that can fund all of it.
		uint256 pending = pendingWithdrawals;
		if (pending > 0 && primaryAmountNeeded == 0 && secondaryAmountNeeded == 0) {
			partitionedFunds += totalPrimaryWithdraw;
			partitionedFundsSecondary += totalSecondaryWithdraw;
			epochWithdrawalsProcessed[currentEpoch] = true;
			pendingWithdrawals = 0;
			_burn(address(this), pending);
		}

		delete pendingDeposits;
		delete pendingDepositsSecondary;
		_mint(address(this), sharesToMint);

		// Snapshot the executed prices and advance epoch.
		_epochData[currentEpoch] = EpochData({
			epochNumber: currentEpoch,
			depositPricePrimary: dpP,
			depositPriceSecondary: dpS,
			withdrawalPricePrimary: wpP,
			withdrawalPriceSecondary: wpS,
			timestamp: block.timestamp
		});
		epoch = currentEpoch + 1;
		isEpochLocked = false;
		emit EpochUnlocked();
		emit EpochExecuted(currentEpoch);
	}

	/// @notice Settle an expired series via the option registry and decrement the
	///         matching collateral allocation counter. Caches `seriesInfo` before
	///         `settle()` because the registry deletes it.
	/// @dev Reverts `LP_CollateralAssetInvalid` if the cached collateral is neither
	///      `secondaryAsset` nor `primaryAsset`. The check runs after `settle()`, so the
	///      registry's own reverts for a missing or unsettleable series surface unchanged.
	function settleVault(address seriesAddress) external isKeeperOrGovernor nonReentrant returns (uint256) {
		IPhysicalOptionRegistry optionRegistry = _getOptionRegistry();
		address secondary = secondaryAsset;

		// MUST cache seriesInfo before settle the registry deletes seriesInfo[seriesAddress]
		// inside settle(), so reading it afterwards returns a zero struct whose collateral
		// field is address(0), which classifies every settlement as primary-collateral
		// (the wrong branch for any secondary-collateral series).
		Types.OptionSeries memory seriesInfo = optionRegistry.getSeriesInfo(seriesAddress);
		bool wasSecondaryCollateral = (seriesInfo.collateral == secondary);

		(
			,
			address tokenReturned,
			uint256 amountReturned,
			uint256 amountLost,
			,
			uint256 vaultId,
			uint256 originalCollateral
		) = optionRegistry.settle(seriesAddress);

		// The leangamma vault is fully destroyed at settlement, so the entire `originalCollateral`
		// allocated for this series leaves the global counter regardless of which path returned
		// the funds. Using `originalCollateral` directly closes the partial-ITM ghost-allocation
		// drift where both opposite-token payout and residual collateral are returned together.
		if (!wasSecondaryCollateral) {
			if (seriesInfo.collateral != primaryAsset) revert LP_CollateralAssetInvalid();
			uint256 alloc = collateralAllocated;
			uint256 delta = originalCollateral >= alloc ? alloc : originalCollateral;
			collateralAllocated = alloc - delta;
		} else {
			uint256 alloc = secondaryCollateralAllocated;
			uint256 delta = originalCollateral >= alloc ? alloc : originalCollateral;
			secondaryCollateralAllocated = alloc - delta;
		}

		emit SettleVault(seriesAddress, tokenReturned, amountReturned, amountLost, msg.sender, vaultId);
		return amountReturned;
	}

	/// @notice Pay accumulated primary + secondary protocol fees to the governor; zeroes both buckets.
	/// @dev onlyGovernor guarantees msg.sender == authority.governor(), so fees go to msg.sender.
	function withdrawProtocolFees() external onlyGovernor nonReentrant {
		(uint256 primaryAmount, uint256 secondaryAmount) = _payFees(msg.sender, false);
		emit ProtocolFeesWithdrawn(msg.sender, primaryAmount, primaryAsset);
		emit ProtocolFeesWithdrawn(msg.sender, secondaryAmount, secondaryAsset);
	}

	/// @notice Curator pulls own primary + secondary fee buckets.
	function withdrawCuratorFees() external onlyManager nonReentrant {
		_flushCurator(authority.manager());
	}

	/// @notice Governor flushes accumulated curator fees to the manager.
	function flushCuratorFees() external onlyGovernor nonReentrant {
		_flushCurator(authority.manager());
	}

	function _flushCurator(address manager) internal { 
		if (manager == address(0)) revert LP_ZeroManager();
		(uint256 primaryAmount, uint256 secondaryAmount) = _payFees(manager, true);
		emit CuratorFeesWithdrawn(manager, primaryAmount, primaryAsset); 
		emit CuratorFeesWithdrawn(manager, secondaryAmount, secondaryAsset);
	}

	/// @dev Pays out ALL accumulated fees (primary + secondary) to `to`. `isCurator=false` →
	///      protocol fees; `isCurator=true` → curator fees. Amount computed internally from fee
	///      buckets — no caller-supplied amount prevents generic-drain primitives.
	function _payFees(address to, bool isCurator) internal returns (uint256 primaryAmount, uint256 secondaryAmount) {
		if (isCurator) {
			primaryAmount = accumulatedCuratorFees;
			secondaryAmount = accumulatedCuratorFeesSecondary;
			accumulatedCuratorFees = 0;
			accumulatedCuratorFeesSecondary = 0;
		} else {
			primaryAmount = accumulatedProtocolFees;
			secondaryAmount = accumulatedProtocolFeesSecondary;
			accumulatedProtocolFees = 0;
			accumulatedProtocolFeesSecondary = 0;
		}

		if (primaryAmount > 0) {
			IERC20(primaryAsset).safeTransfer(to, primaryAmount);
		}
		if (secondaryAmount > 0) {
			IERC20(secondaryAsset).safeTransfer(to, secondaryAmount);
		}
	}

	/// @notice Snapshot of the four executed prices and timestamp for an executed epoch.
	function getEpochData(uint256 _epoch) external view override returns (EpochData memory) {
		return _epochData[_epoch];
	}

	/// @notice Deposit `_amount` of primary asset toward the current epoch. Reverts with
	///         `LP_DepositLegClosed` when `depositMode` is `SecondaryOnly` or `None`, with
	///         `LP_DepositBelowDust` when `_amount < minPrimaryDeposit` (0 at deploy, set by the
	///         governor), and with `LP_DepositCapExceeded` when `depositCapPrimary` is set and
	///         `getAvailableBalance() + collateralAllocated + pendingDeposits + _amount` exceeds it.
	/// @dev   Share inflation: with a tiny share supply a donation can make one share worth more than a
	///        later deposit, which is then minted zero shares. A public vault should not run an epoch
	///        with small deposits or a single depositor.
	function depositPrimary(uint256 _amount) external override whenNotPaused nonReentrant epochNotLocked returns (bool) {
		return _deposit(_amount, true);
	}

	/// @notice Deposit `_amount` of secondary asset toward the current epoch. Reverts when
	///         `_amount < minSecondaryDeposit` (100 whole secondary tokens at deploy, the
	///         governor can change it) with
	///         `LP_DepositBelowDust`, and with `LP_DepositLegClosed` when `depositMode` is
	///         `PrimaryOnly` or `None`, and with `LP_DepositCapExceeded` when
	///         `depositCapSecondary` is set and `getAvailableSecondary() +
	///         secondaryCollateralAllocated + pendingDepositsSecondary + _amount` exceeds it.
	/// @dev   Same share-inflation caveat as `depositPrimary`.
	function depositSecondary(uint256 _amount) external override whenNotPaused nonReentrant epochNotLocked returns (bool) {
		return _deposit(_amount, false);
	}

	function _deposit(uint256 _amount, bool isPrimary) internal returns (bool) {
		if (_amount == 0) revert LP_InvalidAmount();
		// DepositMode values double as a closed-leg bitmask: bit 0 closes secondary
		// (PrimaryOnly, None), bit 1 closes primary (SecondaryOnly, None).
		if (uint8(depositMode) & (isPrimary ? 2 : 1) != 0) revert LP_DepositLegClosed();
		if (_amount < (isPrimary ? minPrimaryDeposit : minSecondaryDeposit)) revert LP_DepositBelowDust();
		// Leg cap: free + allocated + pending + this deposit must stay within it (0 = no cap).
		uint256 cap = isPrimary ? depositCapPrimary : depositCapSecondary;
		if (
			cap != 0 &&
			(isPrimary
				? getAvailableBalance() + collateralAllocated + pendingDeposits
				: getAvailableSecondary() + secondaryCollateralAllocated + pendingDepositsSecondary) + _amount > cap
		) revert LP_DepositCapExceeded();

		if (isWhitelistEnabled && !whitelistedAddresses[msg.sender]) revert LP_AddressNotWhitelisted();

		// Auto-redeem any stale prior receipt (covers both legs together).
		IPhysicalAccounting.DepositReceipt memory existingReceipt = depositReceipts[msg.sender];
		if (
			existingReceipt.epoch != 0 &&
			existingReceipt.epoch < epoch &&
			(existingReceipt.amountPrimary > 0 || existingReceipt.amountSecondary > 0)
		) {
			_redeem();
		}

		uint256 currentEpoch = epoch;
		IPhysicalAccounting accounting = _getAccounting();

		if (isPrimary) {
			uint256 newAmountPrimary = accounting.depositPrimary(msg.sender, _amount);
			IPhysicalAccounting.DepositReceipt memory r = depositReceipts[msg.sender];
			uint256 keepSecondary = (r.epoch == currentEpoch ? r.amountSecondary : 0);
			depositReceipts[msg.sender] = IPhysicalAccounting.DepositReceipt({
				epoch: uint128(currentEpoch),
				amountPrimary: newAmountPrimary,
				amountSecondary: keepSecondary
			});
			pendingDeposits += _amount;
			emit DepositPrimary(msg.sender, _amount, currentEpoch);
			IERC20(primaryAsset).safeTransferFrom(msg.sender, address(this), _amount);
		} else {
			uint256 newAmountSecondary = accounting.depositSecondary(msg.sender, _amount);
			IPhysicalAccounting.DepositReceipt memory r = depositReceipts[msg.sender];
			uint256 keepPrimary = (r.epoch == currentEpoch ? r.amountPrimary : 0);
			depositReceipts[msg.sender] = IPhysicalAccounting.DepositReceipt({
				epoch: uint128(currentEpoch),
				amountPrimary: keepPrimary,
				amountSecondary: newAmountSecondary
			});
			pendingDepositsSecondary += _amount;
			emit DepositSecondary(msg.sender, _amount, currentEpoch);
			IERC20(secondaryAsset).safeTransferFrom(msg.sender, address(this), _amount);
		}
		return true;
	}

	/// @notice Mint shares from a prior-epoch deposit receipt (sums both legs at receipt-epoch prices). Idempotent.
	function redeem() external override whenNotPaused nonReentrant returns (uint256) {
		return _redeem();
	}

	/// @notice Keeper or governor cancels `_depositor`'s pending deposit: both legs of the
	///         receipt, in full. Both pending counters drop by the receipt amounts, the receipt
	///         is deleted and the tokens go back to `_depositor` in this call.
	/// @dev    A pending deposit always carries the current epoch: execute converts every
	///         pending deposit into shares and advances the epoch. A receipt with an older epoch
	///         is already shares waiting for `redeem`, so it is refused with
	///         `LP_NoPendingDeposit`, as are an absent receipt and an already cancelled one.
	///         Works while the epoch is locked, after prices are set and while the pool is
	///         paused: execute mints shares from the pending counters at execution, so a
	///         cancelled deposit never receives shares.
	///         USDC blacklist: when a USDC refund is due it is pushed to `_depositor`. If USDC
	///         has blacklisted that address, has blacklisted the pool, or is paused, the
	///         transfer reverts, the whole call reverts and the deposit stays pending and
	///         executes into shares as usual. A receipt with no USDC skips the USDC transfer.
	///         Token assumption: both legs must be plain ERC20s that move exactly the amount
	///         asked (WHYPE, USDC). With a fee-on-transfer or rebasing token, the pool balance
	///         can drift from the pending counters, so a cancel could pay one depositor out of
	///         funds owed to others. A token with transfer callbacks lets the recipient refuse
	///         its refund and observe the pool mid-call; `nonReentrant` blocks re-entry into the
	///         guarded pool functions, while views and role-gated setters stay callable. Such
	///         assets need a separate review.
	function cancelDeposit(address _depositor) external isKeeperOrGovernor nonReentrant {
		IPhysicalAccounting.DepositReceipt memory r = depositReceipts[_depositor];
		uint256 currentEpoch = epoch;
		if (r.epoch != currentEpoch) revert LP_NoPendingDeposit();
		delete depositReceipts[_depositor];
		pendingDeposits -= r.amountPrimary;
		pendingDepositsSecondary -= r.amountSecondary;
		emit DepositCancelled(_depositor, r.amountPrimary, r.amountSecondary, currentEpoch);
		if (r.amountPrimary > 0) IERC20(primaryAsset).safeTransfer(_depositor, r.amountPrimary);
		if (r.amountSecondary > 0) IERC20(secondaryAsset).safeTransfer(_depositor, r.amountSecondary);
	}

	/// @notice Initiate a withdrawal of `_shares`, covering both legs. The shares move into
	///         the pool's escrow and join the withdrawal queue; they are burned when an epoch
	///         processes the queue, and `completeWithdraw` then pays both legs.
	/// @dev Off-chain "can initiate" / "max initiable shares" computation:
	///        canInitiate = !paused()
	///                   && !isEpochLocked()
	///                   && withdrawalReceipts[user].shares == 0
	///        maxShares  = IERC20(pool).balanceOf(user)              // pulled from wallet via _transfer
	///      Floor: `_shares >= minSecondaryWithdraw` (dust guard for the decimal-asymmetry pair).
	///      Reverts: LP_InvalidShareAmount (zero), LP_WithdrawBelowDust (< minSecondaryWithdraw),
	///      LP_EpochLocked (epoch locked), LP_WithdrawPending (existing receipt).
	function initiateWithdraw(uint256 _shares) external override whenNotPaused nonReentrant epochNotLocked {
		if (_shares == 0) revert LP_InvalidShareAmount();
		if (_shares < minSecondaryWithdraw) revert LP_WithdrawBelowDust();
		if (withdrawalReceipts[msg.sender].shares > 0) revert LP_WithdrawPending();
		IPhysicalAccounting.DepositReceipt memory existingDeposit = depositReceipts[msg.sender];
		if (
			existingDeposit.epoch != 0 &&
			existingDeposit.epoch < epoch &&
			(existingDeposit.amountPrimary > 0 || existingDeposit.amountSecondary > 0)
		) {
			_redeem();
		}
		uint256 currentEpoch = epoch;
		withdrawalReceipts[msg.sender] = VaultWithdrawalReceipt({
			epoch: uint128(currentEpoch),
			shares: _shares
		});
		pendingWithdrawals += _shares;
		emit InitiateWithdraw(msg.sender, _shares, currentEpoch);
		_transfer(msg.sender, address(this), _shares);
	}

	/// @notice Pay both legs of the user's processed withdrawal receipt at the processing
	///         epoch's two withdrawal prices and clear the receipt. The receipt's shares were
	///         already burned when the epoch processed the queue. Reverts if no receipt or not
	///         processed yet.
	function completeWithdraw()
		external
		override
		whenNotPaused
		nonReentrant
		returns (uint256 primaryAmount, uint256 secondaryAmount)
	{
		VaultWithdrawalReceipt memory receipt = withdrawalReceipts[msg.sender];
		if (receipt.shares == 0) revert LP_NoExistingWithdrawal();
		uint256 processedEpoch = _findProcessedEpoch(receipt.epoch);
		IPhysicalAccounting accounting = _getAccounting();
		primaryAmount = accounting.amountForShares(receipt.shares, epochWithdrawalPricePrimary[processedEpoch]);
		secondaryAmount = accounting.amountForShares(receipt.shares, epochWithdrawalPriceSecondary[processedEpoch]);

		delete withdrawalReceipts[msg.sender];
		partitionedFunds -= primaryAmount;
		partitionedFundsSecondary -= secondaryAmount;
		emit Withdraw(msg.sender, primaryAmount, secondaryAmount, receipt.shares, processedEpoch);
		if (primaryAmount > 0) IERC20(primaryAsset).safeTransfer(msg.sender, primaryAmount);
		if (secondaryAmount > 0) IERC20(secondaryAsset).safeTransfer(msg.sender, secondaryAmount);
	}

	/// @notice Available primary balance for writing primary-collateral series. Excludes
	///         pendingDeposits (deposit isolation from option writing) and reserved buckets.
	function getAvailableBalance() public view returns (uint256) {
		uint256 balance = ERC20(primaryAsset).balanceOf(address(this));
		uint256 reserved = partitionedFunds + pendingDeposits + accumulatedProtocolFees + accumulatedCuratorFees;
		return balance > reserved ? balance - reserved : 0;
	}

	/// @notice Available secondary balance for writing secondary-collateral series.
	function getAvailableSecondary() public view returns (uint256) {
		uint256 balance = IERC20(secondaryAsset).balanceOf(address(this));
		uint256 reserved = partitionedFundsSecondary
			+ pendingDepositsSecondary
			+ accumulatedProtocolFeesSecondary
			+ accumulatedCuratorFeesSecondary;
		return balance > reserved ? balance - reserved : 0;
	}

	function handlerIssue(Types.OptionSeries memory optionSeries) external override whenNotPaused nonReentrant onlyHandler returns (address) {
		return _issue(optionSeries, _getOptionRegistry());
	}

	function handlerWriteOption(
		Types.OptionSeries memory optionSeries,
		address seriesAddress,
		uint256 amount,
		uint256 premium,
		address premiumToken,
		address recipient
	) external override whenNotPaused nonReentrant onlyHandler epochNotLocked returns (uint256) {
		return _writeOption(optionSeries, seriesAddress, amount, premium, premiumToken, recipient);
	}

	function handlerBuybackOption(
		Types.OptionSeries memory optionSeries,
		uint256 amount,
		address seriesAddress,
		uint256 premium,
		address premiumToken,
		address seller
	) external override whenNotPaused nonReentrant onlyHandler epochNotLocked returns (uint256) {
		return _buybackOption(optionSeries, amount, seriesAddress, premium, premiumToken, seller);
	}

	function _issue(Types.OptionSeries memory optionSeries, IPhysicalOptionRegistry optionRegistry)
		internal
		returns (address series)
	{
		if (optionSeries.collateral != primaryAsset && optionSeries.collateral != secondaryAsset) revert LP_CollateralAssetInvalid();
		if (optionSeries.underlying != underlyingAsset) revert LP_UnderlyingAssetInvalid();
		if (optionSeries.strikeAsset != strikeAsset) revert LP_StrikeAssetInvalid();
		series = optionRegistry.issue(optionSeries);
		if (series == address(0)) revert LP_IssuanceFailed();
	}

	function _writeOption(
		Types.OptionSeries memory optionSeries,
		address seriesAddress,
		uint256 amount,
		uint256 premium,
		address premiumToken,
		address recipient
	) internal returns (uint256) {
		address _primary = primaryAsset;
		address _secondary = secondaryAsset;
		
		address collateralAsset = optionSeries.collateral;
		bool isSecondaryCollateral = (collateralAsset == _secondary);

		uint256 collateral;
		{
			uint8 collateralDec = ERC20(collateralAsset).decimals();
			if (optionSeries.isPut) {
				uint256 numerator = amount * uint256(optionSeries.strike) * (10 ** collateralDec);
				collateral = (numerator == 0) ? 0 : (numerator + OPYN_AMOUNT_STRIKE_PRODUCT_DECIMALS - 1) / OPYN_AMOUNT_STRIKE_PRODUCT_DECIMALS; 
			} else {
				if (collateralDec >= 8) {
					collateral = amount * (10 ** (collateralDec - 8));
				} else {
					uint256 divisor = 10 ** (8 - collateralDec);
					collateral = (amount + divisor - 1) / divisor;
				}
			}
		}

		bool isPrimaryPremium = (premiumToken == _primary);
		uint256 saleFee = (optionSaleFee > 0 && premium > 0) ? (premium * optionSaleFee) / MAX_BPS : 0;
		if (saleFee > 0) {
			uint256 curatorShare = (saleFee * curatorFeeShare) / MAX_BPS;
			uint256 protocolShare = saleFee - curatorShare;
			if (isPrimaryPremium) {
				accumulatedCuratorFees += curatorShare;
				accumulatedProtocolFees += protocolShare;
			} else {
				accumulatedCuratorFeesSecondary += curatorShare;
				accumulatedProtocolFeesSecondary += protocolShare;
			}
			emit OptionFeeCollected(seriesAddress, saleFee, curatorShare, protocolShare);
		}

		// Collateral check — getAvailableBalance excludes pendingDeposits (deposit isolation)
		if (isSecondaryCollateral) {
			if (collateral > getAvailableSecondary()) revert LP_InsufficientSecondary();
		} else {
			if (collateral > getAvailableBalance()) revert LP_InsufficientAvailable();
		}

		IPhysicalOptionRegistry optionRegistry = _getOptionRegistry();
		IERC20(collateralAsset).forceApprove(address(optionRegistry), collateral);
		uint256 otokenBalanceBefore = IERC20(seriesAddress).balanceOf(address(this));
		(, uint256 collateralUsed) = optionRegistry.open(seriesAddress, amount, collateral);
		uint256 otokensReceived = IERC20(seriesAddress).balanceOf(address(this)) - otokenBalanceBefore;

		if (isSecondaryCollateral) {
			secondaryCollateralAllocated += collateralUsed;
		} else {
			collateralAllocated += collateralUsed;
		}
		emit WriteOption(seriesAddress, amount, premium, collateralUsed, recipient);

		IERC20(seriesAddress).safeTransfer(recipient, otokensReceived);
		return amount;
	}

	function _buybackOption(
		Types.OptionSeries memory optionSeries,
		uint256 amount,
		address seriesAddress,
		uint256 premium,
		address premiumToken,
		address seller
	) internal returns (uint256) {
		address _primary = primaryAsset;
		address _secondary = secondaryAsset;
		
		IPhysicalOptionRegistry optionRegistry = _getOptionRegistry();
		(, uint256 collateralReturned) = optionRegistry.close(seriesAddress, amount, seller);

		bool isSecondaryCollateral = (optionSeries.collateral == _secondary);

		if (premiumToken == _primary) {
			if (getAvailableBalance() < premium) revert LP_InsufficientFundsForPremium();
		} else {
			if (getAvailableSecondary() < premium) revert LP_InsufficientSecondaryForPremium();
		}

		// NOTE: collateralReturned may differ from original allocation by ≤1 wei due to Opyn
		// rounding on partial closes. Drift bounded by 1 wei per partial buyback; resets on full settlement.
		if (isSecondaryCollateral) {
			if (collateralReturned <= secondaryCollateralAllocated) {
				secondaryCollateralAllocated -= collateralReturned;
			} else {
				secondaryCollateralAllocated = 0;
			}
		} else {
			if (collateralReturned <= collateralAllocated) {
				collateralAllocated -= collateralReturned;
			} else {
				collateralAllocated = 0;
			}
		}

		if (premium > 0) {
			IERC20(premiumToken).safeTransfer(seller, premium);
		}

		emit BuybackOption(seriesAddress, amount, premium, collateralReturned, seller);
		return amount;
	}

	function _redeem() internal returns (uint256) {
		(uint256 toRedeem, IPhysicalAccounting.DepositReceipt memory depositReceipt) = _getAccounting().redeem(
			msg.sender
		);
		if (toRedeem == 0) {
			depositReceipts[msg.sender] = depositReceipt;
			return 0;
		}
		delete depositReceipts[msg.sender];
		emit Redeem(msg.sender, toRedeem, depositReceipt.epoch); 
		_transfer(address(this), msg.sender, toRedeem);
		return toRedeem;
	}

	/// @dev Forward-scan from `withdrawalEpoch` to the first epoch that processed the
	///      withdrawal queue. Reverts when none. Both legs of a receipt are paid at that one
	///      epoch's prices.
	function _findProcessedEpoch(uint128 withdrawalEpoch) internal view returns (uint256) {
		uint256 currentEpoch = epoch;
		for (uint256 i = withdrawalEpoch; i < currentEpoch; i++) {
			if (epochWithdrawalsProcessed[i]) return i;
		}
		revert LP_WithdrawalNotProcessed();
	}

	function _getAccounting() internal view returns (IPhysicalAccounting) {
		return IPhysicalAccounting(protocol.accounting());
	}

	function _getOptionRegistry() internal view returns (IPhysicalOptionRegistry) {
		return IPhysicalOptionRegistry(protocol.optionRegistry());
	}

	/// @dev Asymmetric whitelist enforcement is INTENTIONAL: once a user has shares,
	///      they can always exit. The `from != address(this) && to != address(this)` condition
	///      is load-bearing: it exempts every share-flow that goes THROUGH the pool (withdrawal
	///      escrow, redeem, mint/burn during epoch execution). Touching that condition can
	///      either gate a previously-whitelisted user out of their own withdrawal — breaking
	///      exit liveness — or bypass whitelist on a true address-to-address transfer.
	function _update(address from, address to, uint256 value) internal virtual override {
		if (from != address(0) && to != address(0) && from != address(this) && to != address(this)) {
			if (isWhitelistEnabled) {
				if (!whitelistedAddresses[from]) revert LP_SenderNotWhitelisted();
				if (!whitelistedAddresses[to]) revert LP_RecipientNotWhitelisted();
			}
		}
		super._update(from, to, value);
	}

	function _authorizeUpgrade(address newImplementation) internal view override onlyUpgrader {
		newImplementation;
	}
}
