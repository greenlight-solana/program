use pinocchio::program_error::ProgramError;

/// Custom error codes. Surfaced on-chain as `Custom(code)`, so the app and the
/// tests can tell a policy revert from a Phoenix revert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GreenlightError {
    /// The signer is not the `authority` of the Phoenix trader account.
    NotTraderAuthority      = 0x100,
    /// The account passed as trader account is not owned by Phoenix.
    InvalidTraderAccount    = 0x101,
    /// The policy account is not this program's, or is not a policy.
    InvalidPolicyAccount    = 0x102,
    /// Policy parameters failed validation.
    InvalidPolicyParams     = 0x103,
    /// The signer is not the owner recorded on the policy.
    NotPolicyOwner          = 0x104,
    /// The signer is not the agent recorded on the policy.
    NotPolicyAgent          = 0x105,
    /// The trader account passed in is not the one the policy names.
    TraderAccountMismatch   = 0x106,
    /// The policy has expired.
    PolicyExpired           = 0x107,
    /// The delegate account is not this trader account's delegate PDA, or
    /// what is at that address is not a delegate account of this program's.
    InvalidDelegate         = 0x108,
    /// The orderbook account is not a Phoenix orderbook.
    InvalidOrderbook        = 0x109,
    /// The account is a policy, in a layout version this program does not
    /// read.
    UnsupportedPolicyVersion = 0x10A,
    /// Post-trade free collateral is below the policy minimum.
    BelowMinFreeCollateral  = 0x110,
    /// Post-trade effective collateral is below the policy floor (loss cap).
    BelowCollateralFloor    = 0x111,
    /// The order's market is not on the policy's list.
    MarketNotAllowed        = 0x112,
    /// The order is larger than the policy's per-order cap for its market.
    OrderTooLarge           = 0x113,
    /// The position after the order is larger than the policy's cap for its
    /// market.
    PositionTooLarge        = 0x114,
    /// The order has no size in base lots.
    OrderSizeZero           = 0x115,
    /// The owner stopped every agent after this policy was granted, and has
    /// not renewed it since.
    PolicyStopped           = 0x116,
    /// The policy does not let its agent leave orders resting on the book.
    RestingOrdersNotAllowed = 0x117,
    /// The agent already has as many orders resting as its policy allows.
    TooManyRestingOrders    = 0x118,
    /// The order named for cancelling is not one this policy has resting.
    NotARestingOrder        = 0x119,
    /// The policy still has orders resting on the book, so it cannot be
    /// closed, or made to allow fewer, until they are cancelled or have run
    /// out.
    RestingOrdersRemain     = 0x11A,
}

impl From<GreenlightError> for ProgramError {
    fn from(error: GreenlightError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
