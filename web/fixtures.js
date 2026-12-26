// Embedded reference fixtures matching fixtures/vault-secure/* and fixtures/vault-vulnerable/*
// Enables 100% offline local exploration even when opening web/index.html directly via file://

export const EMBEDDED_FIXTURES = {
  secureIdl: `{
  "address": "Vau1tSecuRe11111111111111111111111111111111",
  "metadata": {
    "name": "treasury_vault",
    "version": "1.0.0",
    "spec": "0.1.0",
    "description": "Hardened Anchor 0.30+ SOL Treasury Vault reference fixture for AnchorPulse."
  },
  "instructions": [
    {
      "name": "initialize_vault",
      "docs": ["Initialize a PDA-owned treasury vault bound to an authority signer."],
      "discriminator": [48, 191, 163, 44, 71, 129, 63, 164],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116] },
              { "kind": "account", "path": "authority" },
              { "kind": "arg", "path": "vault_id" }
            ]
          }
        },
        { "name": "authority", "writable": true, "signer": true },
        { "name": "system_program", "address": "11111111111111111111111111111111" }
      ],
      "args": [{ "name": "vault_id", "type": "u64" }]
    },
    {
      "name": "deposit",
      "docs": ["Deposit SOL into the authority-owned vault with checked arithmetic."],
      "discriminator": [242, 35, 198, 137, 82, 225, 242, 182],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116] },
              { "kind": "account", "path": "authority" },
              { "kind": "account", "path": "vault.vault_id", "account": "VaultState" }
            ]
          }
        },
        { "name": "authority", "writable": true, "signer": true, "relations": ["vault"] },
        { "name": "system_program", "address": "11111111111111111111111111111111" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "withdraw",
      "docs": ["Withdraw SOL from the vault with signer, has_one, and checked_sub validation."],
      "discriminator": [183, 18, 70, 156, 148, 109, 161, 34],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116] },
              { "kind": "account", "path": "authority" },
              { "kind": "account", "path": "vault.vault_id", "account": "VaultState" }
            ]
          }
        },
        { "name": "authority", "writable": true, "signer": true, "relations": ["vault"] }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "close_vault",
      "docs": ["Safely close an empty vault and reclaim rent to the verified authority."],
      "discriminator": [141, 103, 17, 126, 72, 75, 29, 29],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116] },
              { "kind": "account", "path": "authority" },
              { "kind": "account", "path": "vault.vault_id", "account": "VaultState" }
            ]
          }
        },
        { "name": "authority", "writable": true, "signer": true, "relations": ["vault"] }
      ],
      "args": []
    }
  ],
  "accounts": [
    { "name": "VaultState", "discriminator": [228, 196, 82, 165, 98, 210, 235, 152] }
  ],
  "events": [
    { "name": "VaultUpdated", "discriminator": [93, 187, 145, 216, 134, 201, 3, 105] }
  ],
  "errors": [
    { "code": 6000, "name": "ZeroAmount", "msg": "Amount must be greater than zero." },
    { "code": 6001, "name": "MathOverflow", "msg": "Arithmetic overflow detected." },
    { "code": 6002, "name": "InsufficientFunds", "msg": "Insufficient vault balance." },
    { "code": 6003, "name": "VaultNotEmpty", "msg": "Vault balance must be zero before closing." }
  ],
  "types": [
    {
      "name": "VaultState",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "authority", "type": "pubkey" },
          { "name": "vault_id", "type": "u64" },
          { "name": "balance", "type": "u64" },
          { "name": "bump", "type": "u8" }
        ]
      }
    },
    {
      "name": "VaultUpdated",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "authority", "type": "pubkey" },
          { "name": "balance", "type": "u64" }
        ]
      }
    }
  ]
}`,
  secureLegacyIdl: `{
  "version": "0.9.0",
  "name": "treasury_vault",
  "metadata": { "address": "Vau1tSecuRe11111111111111111111111111111111" },
  "instructions": [
    {
      "name": "initializeVault",
      "accounts": [
        { "name": "vault", "isMut": true, "isSigner": false },
        { "name": "authority", "isMut": true, "isSigner": true },
        { "name": "systemProgram", "isMut": false, "isSigner": false }
      ],
      "args": [{ "name": "vaultId", "type": "u64" }]
    },
    {
      "name": "deposit",
      "accounts": [
        { "name": "vault", "isMut": true, "isSigner": false },
        { "name": "authority", "isMut": true, "isSigner": true },
        { "name": "systemProgram", "isMut": false, "isSigner": false }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "withdraw",
      "accounts": [
        { "name": "vault", "isMut": true, "isSigner": false },
        { "name": "authority", "isMut": true, "isSigner": true }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "closeVault",
      "accounts": [
        { "name": "vault", "isMut": true, "isSigner": false },
        { "name": "authority", "isMut": true, "isSigner": true }
      ],
      "args": []
    }
  ],
  "accounts": [
    {
      "name": "VaultState",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "authority", "type": "publicKey" },
          { "name": "vault_id", "type": "u64" },
          { "name": "balance", "type": "u64" },
          { "name": "bump", "type": "u8" }
        ]
      }
    }
  ],
  "errors": [
    { "code": 6000, "name": "ZeroAmount", "msg": "Amount must be greater than zero." },
    { "code": 6001, "name": "MathOverflow", "msg": "Arithmetic overflow detected." },
    { "code": 6002, "name": "InsufficientFunds", "msg": "Insufficient vault balance." },
    { "code": 6003, "name": "VaultNotEmpty", "msg": "Vault balance must be zero before closing." }
  ]
}`,
  vulnerableIdl: `{
  "address": "Vau1tVu1n1111111111111111111111111111111111",
  "metadata": {
    "name": "treasury_vault_vulnerable",
    "version": "1.1.0-vuln",
    "spec": "0.1.0",
    "description": "Intentionally vulnerable Anchor IDL fixture with breaking schema & security regressions."
  },
  "instructions": [
    {
      "name": "initialize_vault",
      "discriminator": [48, 191, 163, 44, 71, 129, 63, 164],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116, 95, 118, 50] },
              { "kind": "account", "path": "authority" },
              { "kind": "arg", "path": "vault_id" }
            ]
          }
        },
        { "name": "authority", "writable": true, "signer": true },
        { "name": "system_program", "address": "11111111111111111111111111111111" }
      ],
      "args": [{ "name": "vault_id", "type": "u64" }]
    },
    {
      "name": "deposit",
      "discriminator": [242, 35, 198, 137, 82, 225, 242, 182],
      "accounts": [
        { "name": "authority", "writable": true, "signer": true },
        { "name": "vault", "writable": true }
      ],
      "args": [{ "name": "amount", "type": "u128" }]
    },
    {
      "name": "withdraw",
      "discriminator": [183, 18, 70, 156, 148, 109, 161, 34],
      "accounts": [
        { "name": "vault", "writable": true },
        { "name": "authority", "writable": false, "signer": false }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "execute_cpi_transfer",
      "discriminator": [98, 206, 205, 118, 22, 117, 38, 57],
      "accounts": [
        { "name": "authority", "writable": true, "signer": true },
        { "name": "recipient", "writable": true },
        { "name": "target_program" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "close_vault",
      "discriminator": [141, 103, 17, 126, 72, 75, 29, 29],
      "accounts": [
        { "name": "vault", "writable": true },
        { "name": "authority", "writable": true, "signer": true }
      ],
      "args": []
    },
    {
      "name": "claim_with_custom_bump",
      "discriminator": [94, 129, 147, 61, 46, 113, 247, 59],
      "accounts": [
        {
          "name": "vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [118, 97, 117, 108, 116] },
              { "kind": "account", "path": "authority" }
            ]
          }
        },
        { "name": "authority", "signer": true }
      ],
      "args": [{ "name": "custom_bump", "type": "u8" }]
    }
  ],
  "accounts": [
    { "name": "VaultState", "discriminator": [228, 196, 82, 165, 98, 210, 235, 152] }
  ],
  "errors": [
    { "code": 6000, "name": "ZeroAmount", "msg": "Amount must be greater than zero." },
    { "code": 6001, "name": "InsufficientFunds", "msg": "Insufficient vault balance." }
  ],
  "types": [
    {
      "name": "VaultState",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "authority", "type": "pubkey" },
          { "name": "vault_id", "type": "u64" },
          { "name": "balance", "type": "u64" },
          { "name": "bump", "type": "u8" }
        ]
      }
    }
  ]
}`,
  secureRust: `use anchor_lang::prelude::*;
use anchor_lang::system_program;

declare_id!("Vau1tSecuRe11111111111111111111111111111111");

#[program]
pub mod treasury_vault {
    use super::*;

    pub fn initialize_vault(ctx: Context<InitializeVault>, vault_id: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.authority = ctx.accounts.authority.key();
        vault.vault_id = vault_id;
        vault.balance = 0;
        vault.bump = ctx.bumps.vault;
        Ok(())
    }

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        require!(amount > 0, VaultError::ZeroAmount);

        let cpi_ctx = CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            system_program::Transfer {
                from: ctx.accounts.authority.to_account_info(),
                to: ctx.accounts.vault.to_account_info(),
            },
        );
        system_program::transfer(cpi_ctx, amount)?;

        let vault = &mut ctx.accounts.vault;
        vault.balance = vault
            .balance
            .checked_add(amount)
            .ok_or(VaultError::MathOverflow)?;
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        require!(amount > 0, VaultError::ZeroAmount);
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault
            .balance
            .checked_sub(amount)
            .ok_or(VaultError::InsufficientFunds)?;

        ctx.accounts.vault.sub_lamports(amount)?;
        ctx.accounts.authority.add_lamports(amount)?;
        Ok(())
    }

    pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> {
        require!(ctx.accounts.vault.balance == 0, VaultError::VaultNotEmpty);
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(vault_id: u64)]
pub struct InitializeVault<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + 32 + 8 + 8 + 1,
        seeds = [b"vault", authority.key().as_ref(), &vault_id.to_le_bytes()],
        bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref(), &vault.vault_id.to_le_bytes()],
        bump = vault.bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref(), &vault.vault_id.to_le_bytes()],
        bump = vault.bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(
        mut,
        has_one = authority,
        close = authority,
        seeds = [b"vault", authority.key().as_ref(), &vault.vault_id.to_le_bytes()],
        bump = vault.bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub vault_id: u64,
    pub balance: u64,
    pub bump: u8,
}

#[error_code]
pub enum VaultError {
    #[msg("Amount must be greater than zero.")]
    ZeroAmount,
    #[msg("Arithmetic overflow detected.")]
    MathOverflow,
    #[msg("Insufficient vault balance.")]
    InsufficientFunds,
    #[msg("Vault balance must be zero before closing.")]
    VaultNotEmpty,
}`,
  vulnerableRust: `// SECURITY TEST FIXTURE — INTENTIONALLY VULNERABLE ANCHOR PROGRAM
// DO NOT DEPLOY TO MAINNET OR DEVNET.
// Demonstrates all 8 AnchorPulse static security pre-flight rules (AP-SEC-001 through AP-SEC-008).

use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_lang::solana_program::system_instruction;

declare_id!("Vau1tVu1n1111111111111111111111111111111111");

#[program]
pub mod treasury_vault_vulnerable {
    use super::*;

    // Triggers AP-SEC-004 (init_if_needed without is_initialized guard)
    pub fn initialize_vault(ctx: Context<InitializeVault>, vault_id: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.authority = ctx.accounts.authority.key();
        vault.vault_id = vault_id;
        vault.balance = 0;
        vault.bump = ctx.bumps.vault;
        Ok(())
    }

    // Triggers AP-SEC-006 (unchecked arithmetic +=)
    pub fn deposit(ctx: Context<Deposit>, amount: u128) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance + (amount as u64);
        Ok(())
    }

    // Triggers AP-SEC-001 (missing Signer on authority), AP-SEC-002 (missing /// CHECK:),
    // AP-SEC-003 (missing has_one on mutable vault), AP-SEC-006 (unchecked subtraction)
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance - amount;
        Ok(())
    }

    // Triggers AP-SEC-005 (unchecked invoke CPI using AccountInfo target_program without ID check)
    pub fn execute_cpi_transfer(ctx: Context<ExecuteCpiTransfer>, amount: u64) -> Result<()> {
        let ix = system_instruction::transfer(
            ctx.accounts.authority.key,
            ctx.accounts.recipient.key,
            amount,
        );
        invoke(
            &ix,
            &[
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.recipient.to_account_info(),
                ctx.accounts.target_program.to_account_info(),
            ],
        )?;
        Ok(())
    }

    // Triggers AP-SEC-007 (manual lamport drain without data zeroing / CLOSED_ACCOUNT_DISCRIMINATOR)
    pub fn close_vault(ctx: Context<CloseVaultManual>) -> Result<()> {
        let vault_info = ctx.accounts.vault.to_account_info();
        let dest_info = ctx.accounts.authority.to_account_info();
        let lamports = vault_info.lamports();
        **dest_info.try_borrow_mut_lamports()? = dest_info.lamports() + lamports;
        **vault_info.try_borrow_mut_lamports()? = 0;
        Ok(())
    }

    // Triggers AP-SEC-008 (non-canonical bump via create_program_address & user-supplied bump arg)
    pub fn claim_with_custom_bump(
        ctx: Context<ClaimWithCustomBump>,
        custom_bump: u8,
    ) -> Result<()> {
        let _derived = Pubkey::create_program_address(
            &[b"vault", ctx.accounts.authority.key.as_ref(), &[custom_bump]],
            ctx.program_id,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(vault_id: u64)]
pub struct InitializeVault<'info> {
    #[account(
        init_if_needed,
        payer = authority,
        space = 8 + 32 + 8 + 8 + 1,
        seeds = [b"vault", authority.key().as_ref(), &vault_id.to_le_bytes()],
        bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct ExecuteCpiTransfer<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    /// CHECK: Recipient receives SOL transfer in this fixture
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// CHECK: Intentionally unchecked CPI target program for AP-SEC-005 test
    pub target_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct CloseVaultManual<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(custom_bump: u8)]
pub struct ClaimWithCustomBump<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref()],
        bump = custom_bump
    )]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub vault_id: u64,
    pub balance: u64,
    pub bump: u8,
}

#[error_code]
pub enum VaultError {
    #[msg("Amount must be greater than zero.")]
    ZeroAmount,
    #[msg("Insufficient vault balance.")]
    InsufficientFunds,
}`,
  stakingPoolV1Idl: `{
  "address": "StakePoo11111111111111111111111111111111111",
  "metadata": {
    "name": "token2022_staking_pool",
    "version": "1.0.0",
    "spec": "0.1.0",
    "description": "Hardened Solana Token-2022 Staking Pool reference IDL (v1.0.0) for AnchorPulse Ecosystem Preset Library."
  },
  "instructions": [
    {
      "name": "initialize_pool",
      "docs": ["Initialize a Token-2022 staking pool PDA and dedicated stake vault PDA."],
      "discriminator": [95, 180, 10, 172, 84, 174, 232, 40],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "admin" }
            ]
          }
        },
        { "name": "mint" },
        {
          "name": "stake_vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 118, 97, 117, 108, 116] },
              { "kind": "account", "path": "pool" }
            ]
          }
        },
        { "name": "admin", "writable": true, "signer": true },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" },
        { "name": "system_program", "address": "11111111111111111111111111111111" }
      ],
      "args": [
        { "name": "reward_bps", "type": "u16" },
        { "name": "transfer_fee_bps", "type": "u16" }
      ]
    },
    {
      "name": "stake_tokens",
      "docs": ["Stake Token-2022 tokens via checked_transfer with transfer-fee accounting."],
      "discriminator": [136, 126, 91, 162, 40, 131, 13, 127],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "pool.admin", "account": "StakePool" }
            ]
          }
        },
        {
          "name": "user_stake",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [117, 115, 101, 114, 95, 115, 116, 97, 107, 101] },
              { "kind": "account", "path": "pool" },
              { "kind": "account", "path": "staker" }
            ]
          }
        },
        { "name": "staker", "writable": true, "signer": true, "relations": ["user_stake"] },
        { "name": "staker_ata", "writable": true },
        { "name": "stake_vault", "writable": true },
        { "name": "mint" },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "unstake_tokens",
      "docs": ["Unstake Token-2022 tokens back to staker ATA using canonical PDA signer seeds."],
      "discriminator": [58, 119, 215, 143, 203, 223, 32, 86],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "pool.admin", "account": "StakePool" }
            ]
          }
        },
        {
          "name": "user_stake",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [117, 115, 101, 114, 95, 115, 116, 97, 107, 101] },
              { "kind": "account", "path": "pool" },
              { "kind": "account", "path": "staker" }
            ]
          }
        },
        { "name": "staker", "writable": true, "signer": true, "relations": ["user_stake"] },
        { "name": "staker_ata", "writable": true },
        { "name": "stake_vault", "writable": true },
        { "name": "mint" },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "update_reward_rate",
      "docs": ["Update staking pool reward APR basis points (admin signer required)."],
      "discriminator": [105, 157, 0, 185, 21, 144, 163, 159],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "pool.mint", "account": "StakePool" },
              { "kind": "account", "path": "admin" }
            ]
          }
        },
        { "name": "admin", "signer": true, "relations": ["pool"] }
      ],
      "args": [{ "name": "new_bps", "type": "u16" }]
    }
  ],
  "accounts": [
    { "name": "StakePool", "discriminator": [121, 34, 206, 21, 79, 127, 255, 28] },
    { "name": "UserStakePosition", "discriminator": [123, 46, 248, 17, 240, 135, 201, 17] }
  ],
  "events": [
    { "name": "StakeEvent", "discriminator": [226, 134, 188, 173, 19, 33, 75, 175] }
  ],
  "errors": [
    { "code": 6000, "name": "InvalidRewardBps", "msg": "Reward basis points exceed maximum cap." },
    { "code": 6001, "name": "InsufficientStake", "msg": "Staked balance is insufficient for withdrawal." },
    { "code": 6002, "name": "UnauthorizedAdmin", "msg": "Signer does not match pool admin." }
  ],
  "types": [
    {
      "name": "StakePool",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "admin", "type": "pubkey" },
          { "name": "mint", "type": "pubkey" },
          { "name": "total_staked", "type": "u64" },
          { "name": "reward_bps", "type": "u16" },
          { "name": "transfer_fee_bps", "type": "u16" },
          { "name": "bump", "type": "u8" }
        ]
      }
    },
    {
      "name": "UserStakePosition",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "owner", "type": "pubkey" },
          { "name": "pool", "type": "pubkey" },
          { "name": "staked_amount", "type": "u64" },
          { "name": "reward_debt", "type": "u128" },
          { "name": "bump", "type": "u8" }
        ]
      }
    },
    {
      "name": "StakeEvent",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "pool", "type": "pubkey" },
          { "name": "staker", "type": "pubkey" },
          { "name": "amount", "type": "u64" }
        ]
      }
    }
  ]
}`,
  stakingPoolV2Idl: `{
  "address": "StakePoo11111111111111111111111111111111111",
  "metadata": {
    "name": "token2022_staking_pool",
    "version": "2.0.0-rc1",
    "spec": "0.1.0",
    "description": "Candidate v2.0.0 Token-2022 Staking Pool upgrade introducing CRITICAL signer drop, PDA seed schema shift, and breaking layout mutation."
  },
  "instructions": [
    {
      "name": "initialize_pool",
      "docs": ["Initialize a Token-2022 staking pool PDA with shifted v2 seed prefix."],
      "discriminator": [95, 180, 10, 172, 84, 174, 232, 40],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108, 95, 118, 50] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "admin" }
            ]
          }
        },
        { "name": "mint" },
        {
          "name": "stake_vault",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 118, 97, 117, 108, 116] },
              { "kind": "account", "path": "pool" }
            ]
          }
        },
        { "name": "admin", "writable": true, "signer": true },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" },
        { "name": "system_program", "address": "11111111111111111111111111111111" }
      ],
      "args": [
        { "name": "reward_bps", "type": "u16" },
        { "name": "transfer_fee_bps", "type": "u16" }
      ]
    },
    {
      "name": "stake_tokens",
      "docs": ["Stake Token-2022 tokens into shifted v2 pool PDA."],
      "discriminator": [136, 126, 91, 162, 40, 131, 13, 127],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108, 95, 118, 50] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "pool.admin", "account": "StakePool" }
            ]
          }
        },
        {
          "name": "user_stake",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [117, 115, 101, 114, 95, 115, 116, 97, 107, 101] },
              { "kind": "account", "path": "pool" },
              { "kind": "account", "path": "staker" }
            ]
          }
        },
        { "name": "staker", "writable": true, "signer": true, "relations": ["user_stake"] },
        { "name": "staker_ata", "writable": true },
        { "name": "stake_vault", "writable": true },
        { "name": "mint" },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "unstake_tokens",
      "docs": ["Unstake Token-2022 tokens back to staker ATA."],
      "discriminator": [58, 119, 215, 143, 203, 223, 32, 86],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "mint" },
              { "kind": "account", "path": "pool.admin", "account": "StakePool" }
            ]
          }
        },
        {
          "name": "user_stake",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [117, 115, 101, 114, 95, 115, 116, 97, 107, 101] },
              { "kind": "account", "path": "pool" },
              { "kind": "account", "path": "staker" }
            ]
          }
        },
        { "name": "staker", "writable": true, "signer": true, "relations": ["user_stake"] },
        { "name": "staker_ata", "writable": true },
        { "name": "stake_vault", "writable": true },
        { "name": "mint" },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }
      ],
      "args": [{ "name": "amount", "type": "u64" }]
    },
    {
      "name": "update_reward_rate",
      "docs": ["REGRESSION: admin signer requirement accidentally dropped in v2 candidate!"],
      "discriminator": [105, 157, 0, 185, 21, 144, 163, 159],
      "accounts": [
        {
          "name": "pool",
          "writable": true,
          "pda": {
            "seeds": [
              { "kind": "const", "value": [115, 116, 97, 107, 101, 95, 112, 111, 111, 108] },
              { "kind": "account", "path": "pool.mint", "account": "StakePool" },
              { "kind": "account", "path": "admin" }
            ]
          }
        },
        { "name": "admin", "signer": false, "relations": ["pool"] }
      ],
      "args": [{ "name": "new_bps", "type": "u64" }]
    },
    {
      "name": "claim_transfer_fee",
      "docs": ["Withdraw withheld Token-2022 transfer fees to treasury authority."],
      "discriminator": [142, 160, 23, 119, 64, 146, 37, 39],
      "accounts": [
        { "name": "pool", "writable": true },
        { "name": "mint", "writable": true },
        { "name": "treasury_ata", "writable": true },
        { "name": "admin", "signer": true },
        { "name": "token_program", "address": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }
      ],
      "args": []
    }
  ],
  "accounts": [
    { "name": "StakePool", "discriminator": [121, 34, 206, 21, 79, 127, 255, 28] },
    { "name": "UserStakePosition", "discriminator": [123, 46, 248, 17, 240, 135, 201, 17] }
  ],
  "events": [
    { "name": "StakeEvent", "discriminator": [226, 134, 188, 173, 19, 33, 75, 175] }
  ],
  "errors": [
    { "code": 6000, "name": "InvalidRewardBps", "msg": "Reward basis points exceed maximum cap." },
    { "code": 6001, "name": "InsufficientStake", "msg": "Staked balance is insufficient for withdrawal." },
    { "code": 6002, "name": "UnauthorizedAdmin", "msg": "Signer does not match pool admin." }
  ],
  "types": [
    {
      "name": "StakePool",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "admin", "type": "pubkey" },
          { "name": "mint", "type": "pubkey" },
          { "name": "total_staked", "type": "u64" },
          { "name": "reward_bps", "type": "u16" },
          { "name": "transfer_fee_bps", "type": "u16" },
          { "name": "lockup_seconds", "type": "i64" },
          { "name": "bump", "type": "u8" }
        ]
      }
    },
    {
      "name": "UserStakePosition",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "owner", "type": "pubkey" },
          { "name": "pool", "type": "pubkey" },
          { "name": "staked_amount", "type": "u64" },
          { "name": "reward_debt", "type": "u128" },
          { "name": "bump", "type": "u8" }
        ]
      }
    },
    {
      "name": "StakeEvent",
      "type": {
        "kind": "struct",
        "fields": [
          { "name": "pool", "type": "pubkey" },
          { "name": "staker", "type": "pubkey" },
          { "name": "amount", "type": "u64" }
        ]
      }
    }
  ]
}`,
};
