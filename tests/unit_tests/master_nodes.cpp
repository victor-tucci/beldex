// Copyright (c) 2018, The Beldex Project
// 
// All rights reserved.
// 
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
// 
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
// 
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include "gtest/gtest.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_voting.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/verification_context.h"
#include "cryptonote_config.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/hardfork.h"
#include "common/hex.h"
#include "crypto/crypto.h"
#include "ringct/rctOps.h"

#include <cstring>

TEST(master_nodes, staking_requirement)
{
  // NOTE: Thanks for the values @Sonofotis
  const uint64_t atomic_epsilon = cryptonote::config::DEFAULT_DUST_THRESHOLD;

  // LHS of Equation
  // Try underflow
  {
    uint64_t height = 100;
    uint64_t mainnet_requirement   = master_nodes::get_staking_requirement(height);
    ASSERT_EQ(mainnet_requirement,  (45000 * beldex::COIN));
  }

  // Starting height for mainnet
  {
    // NOTE: The maximum staking requirement is 50,000, in atomic units is 50,000,000,000,000 < int64 range (2^63-1)
    // so casting is safe.
    uint64_t height = 101250;
    int64_t mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    ASSERT_EQ(mainnet_requirement,  (45000 * beldex::COIN));
  }

  // Check the requirements are decreasing
  {
    uint64_t height = 209250;
    int64_t mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);
    int64_t  mainnet_expected = (int64_t)((29643 * beldex::COIN) + 670390000);
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // NOTE: Staking Requirement Algorithm Switch 2
  // Sliftly after the boundary when the scheme switches over to a smooth emissions curve to 15k
  {
    uint64_t height = 230704;
    int64_t  mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    int64_t  mainnet_expected = (int64_t)((27164 * beldex::COIN) + 648610000);
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // Check staking requirement on height whose value is different with different floating point rounding modes, we expect FE_TONEAREST.
  {
    uint64_t height = 373200;
    int64_t  mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    int64_t  mainnet_expected = (int64_t)((20839 * beldex::COIN) + 644149350);
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // NOTE: Staking Requirement Algorithm Switch: Integer Math Variant ^____^
  {
    uint64_t height = 450000;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t  mainnet_expected = (18898 * beldex::COIN) + 351896001;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // Just before 15k boundary
  {
    uint64_t height = 999999;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t mainnet_expected = (15000 * beldex::COIN) + 3122689;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // 15k requirement boundary
  {
    uint64_t height = 1000000;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t mainnet_expected = 15000 * beldex::COIN;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }
}

static bool verify_vote(master_nodes::quorum_vote_t const &vote,
                        uint64_t latest_height,
                        cryptonote::vote_verification_context &vvc,
                        master_nodes::quorum const &quorum)
{
  bool result = master_nodes::verify_vote_age(vote, latest_height,vvc, cryptonote::hf::hf17_POS);
  result &= master_nodes::verify_vote_signature(cryptonote::hf::hf20_bulletproof_plus, vote, vvc, quorum);
  return result;
}

TEST(master_nodes, vote_validation)
{
  // Generate a quorum and the voter
  cryptonote::keypair master_node_voter{hw::get_device("default")};
  int voter_index = 0;

  master_nodes::master_node_keys voter_keys;
  voter_keys.pub = master_node_voter.pub;
  voter_keys.key = master_node_voter.sec;

  master_nodes::quorum state = {};
  {
    state.validators.resize(10);
    state.workers.resize(state.validators.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      state.validators[i] = (i == voter_index) ? master_node_voter.pub : cryptonote::keypair{hw::get_device("default")}.pub;
      state.workers[i] = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid vote
  uint64_t block_height = 70;
  master_nodes::quorum_vote_t valid_vote = master_nodes::make_state_change_vote(block_height, voter_index, 1 /*worker_index*/, master_nodes::new_state::decommission,0, voter_keys);
  {
    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(valid_vote, block_height, vvc, state);
    if (!result)
      std::cout << cryptonote::print_vote_verification_context(vvc, &valid_vote) << std::endl;

    ASSERT_TRUE(result);
  }

  // Voters validator index out of bounds
  {
    auto vote           = valid_vote;
    vote.index_in_group = state.validators.size() + 10;
    vote.signature      = master_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Voters worker index out of bounds
  {
    auto vote                      = valid_vote;
    vote.state_change.worker_index = state.workers.size() + 10;
    vote.signature = master_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Signature not valid
  {
    auto vote                       = valid_vote;
    cryptonote::keypair other_voter{hw::get_device("default")};
    vote.signature                  = {};

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too old
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, 1 /*latest_height*/, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too far in the future
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, block_height + 10000, vvc, state);
    ASSERT_FALSE(result);
  }
}

TEST(master_nodes, tx_extra_state_change_validation)
{
  // Generate a quorum and the voter
  std::array<master_nodes::master_node_keys, 10> voters = {};

  master_nodes::quorum state = {};
  {
    state.validators.resize(voters.size());
    state.workers.resize(voters.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      cryptonote::keypair voter{hw::get_device("default")};
      voters[i].pub = voter.pub;
      voters[i].key = voter.sec;
      state.validators[i] = voters[i].pub;
      state.workers[i]    = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid state_change
  cryptonote::tx_extra_master_node_state_change valid_state_change = {};
  cryptonote::hf hf_version = cryptonote::hf::hf11_infinite_staking;
  const uint64_t HEIGHT = 100;
  {
    valid_state_change.block_height       = HEIGHT - 1;
    valid_state_change.master_node_index = 1;
    valid_state_change.votes.reserve(voters.size());
    for (size_t i = 0; i < voters.size(); ++i)
    {
      cryptonote::tx_extra_master_node_state_change::vote vote = {};
      vote.validator_index                                    = i;
      vote.signature = master_nodes::make_signature_from_tx_state_change(valid_state_change, voters[i]);
      valid_state_change.votes.push_back(vote);
    }

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(valid_state_change, HEIGHT, tvc, state, hf_version);
    if (!result)
      std::cout << cryptonote::print_tx_verification_context(tvc) << std::endl;
    ASSERT_TRUE(result);
  }

  // State Change has insufficient votes
  {
    auto state_change = valid_state_change;
    while (state_change.votes.size() >= master_nodes::STATE_CHANGE_MIN_VOTES_TO_CHANGE_STATE)
      state_change.votes.pop_back();

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has duplicated voter
  {
    auto state_change     = valid_state_change;
    state_change.votes[0] = state_change.votes[1];

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with invalid signature
  {
    auto state_change               = valid_state_change;
    state_change.votes[0].signature = state_change.votes[1].signature;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with index out of bounds
  {
    auto state_change                     = valid_state_change;
    state_change.votes[0].validator_index = state.validators.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change master node index is out of bounds
  {
    auto state_change               = valid_state_change;
    state_change.master_node_index = state.workers.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too old
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = master_nodes::verify_tx_state_change(state_change, 0, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too new
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = master_nodes::verify_tx_state_change(state_change, HEIGHT + 1000, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }
}

TEST(master_nodes, min_portions)
{

  cryptonote::hf hf_version = cryptonote::hf::hf9_master_nodes;
  // Test new contributors can *NOT* stake to a registration with under 25% of the total stake if there is more than 25% available.
  {
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {0, cryptonote::old::STAKING_PORTIONS}));
  }
  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, rest});
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = master_nodes::check_master_node_portions(hf_version, {half, half, rest});
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = master_nodes::check_master_node_portions(hf_version, {third, third, third, rest});
    ASSERT_TRUE(result);
  }

  // ===== After hard fork v11 =====
  hf_version = cryptonote::hf::hf11_infinite_staking;

  {
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {0, cryptonote::old::STAKING_PORTIONS}));
  }

  {
    const auto small = cryptonote::old::STAKING_PORTIONS / 8;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - cryptonote::old::STAKING_PORTIONS / 2;
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {cryptonote::old::STAKING_PORTIONS / 2, small, rest}));
  }

  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, rest});
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = master_nodes::check_master_node_portions(hf_version, {half, half, rest});
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = master_nodes::check_master_node_portions(hf_version, {third, third, third, rest});
    ASSERT_TRUE(result);
  }

  // New test for hf_v11: allow less than 25% stake in the presence of large existing contributions
  {
    const auto large = cryptonote::old::STAKING_PORTIONS / 2;
    const auto small_1 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto small_2 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto rest = cryptonote::old::STAKING_PORTIONS - large - small_1 - small_2;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, small_1, small_2, rest});
    ASSERT_TRUE(result);
  }

}


// Test minimum stake contributions (should test pre and post this change)
TEST(master_nodes, min_stake_amount)
{
  /// pre v11
  uint64_t height            = 101250;
  cryptonote::hf hf_version         = cryptonote::hf::hf9_master_nodes;
  uint64_t stake_requirement = master_nodes::get_staking_requirement(height);
  {
    const uint64_t reserved = stake_requirement / 2;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 4);
  }

  {
    const uint64_t reserved = 5 * stake_requirement / 6;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 6);
  }

  /// post v11
  hf_version = cryptonote::hf::hf11_infinite_staking;
  stake_requirement = master_nodes::get_staking_requirement(height);
  {
    // 50% reserved, with 1 contribution, max of 4- the minimum stake should be (50% / 3)
    const uint64_t reserved  = stake_requirement / 2;
    const uint64_t remaining = stake_requirement - reserved;
    uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 3);

    // As above, but with 2 contributions locked up, minimum stake should be (50% / 2)
    min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 2 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 2);
  }

  {
    /// Cannot contribute less than 25% under normal circumstances
    const uint64_t reserved = stake_requirement / 4;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_FALSE(min_stake <= stake_requirement / 6);
  }

  {
    // Cannot contribute less than 25% as first contributor
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, 0, 0/*num_contributions_locked*/);
    ASSERT_TRUE(min_stake >= stake_requirement / 4);
  }

}

// Test master node receive rewards proportionate to the amount they contributed.
TEST(master_nodes, master_node_rewards_proportional_to_portions)
{
  {
    const auto reward_a = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS/2, beldex::COIN);
    const auto reward_b = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS, beldex::COIN);
    ASSERT_TRUE(2 * reward_a == reward_b);
  }

}

TEST(master_nodes, master_node_get_locked_key_image_unlock_height)
{
  uint64_t lock_duration = master_nodes::staking_num_lock_blocks(cryptonote::MAINNET, cryptonote::hf::hf17_POS) / 2;

  {
    uint64_t curr_height   = 100;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t curr_height   = lock_duration - 1;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t curr_height   = lock_duration + 100;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t expected      = lock_duration + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, lock_duration, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t register_height = lock_duration + 1;
    uint64_t curr_height     = register_height + 2;
    uint64_t expected        = curr_height + lock_duration;
    uint64_t unlock_height   = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET,curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }
}

// ---------------------------------------------------------------------------------------------------
// Stake key image rule
// ---------------------------------------------------------------------------------------------------
namespace {

crypto::key_image hex_key_image(std::string_view hex)
{
  crypto::key_image ki;
  EXPECT_TRUE(tools::hex_to_type(hex, ki));
  return ki;
}

// Points of small order on ed25519 (identity, order 2, 4, 4, 8, 8, 8, 8).
const std::vector<std::string_view> small_order_points = {
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
};

struct stake_output
{
  crypto::public_key pub;    // P, the one-time key of the stake output
  crypto::secret_key sec;    // x, with P = xG
  crypto::key_image  image;  // I = x * Hp(P), what a spend of P shows
};

stake_output make_stake_output()
{
  stake_output out;
  crypto::generate_keys(out.pub, out.sec);
  crypto::generate_key_image(out.pub, out.sec, out.image);
  return out;
}

} // namespace

TEST(master_nodes, stake_key_image_rule_accepts_real_key_images)
{
  for (int i = 0; i < 16; ++i)
  {
    const stake_output out = make_stake_output();
    EXPECT_TRUE(master_nodes::is_valid_stake_key_image(out.image));

    crypto::signature sig;
    crypto::generate_key_image_signature(out.image, out.pub, out.sec, sig);
    EXPECT_TRUE(crypto::check_key_image_signature(out.image, out.pub, sig));
  }
}

TEST(master_nodes, stake_key_image_rule_rejects_small_order_parts)
{
  const stake_output out = make_stake_output();
  for (auto hex : small_order_points)
  {
    const crypto::key_image T = hex_key_image(hex);
    EXPECT_FALSE(master_nodes::is_valid_stake_key_image(T)) << hex;

    if (rct::ki2rct(T) == rct::identity())
      continue;
    rct::key shifted;
    rct::addKeys(shifted, rct::ki2rct(out.image), rct::ki2rct(T));
    EXPECT_FALSE(master_nodes::is_valid_stake_key_image(rct::rct2ki(shifted))) << "real key image + " << hex;
  }

  // Bytes that are not a curve point (y = 2 has no x on ed25519).
  EXPECT_FALSE(master_nodes::is_valid_stake_key_image(hex_key_image("0200000000000000000000000000000000000000000000000000000000000000")));
}

// The tx pool refuses a transaction whose stake key image proofs carry an invalid key image. Only the
// key images matter for this check, so the proofs here are unsigned.
TEST(master_nodes, tx_pool_check_finds_invalid_stake_key_images)
{
  const rct::key valid = rct::scalarmultKey(rct::pkGen(), rct::skGen());
  rct::key order2;
  order2.bytes[0] = 0xec;
  for (size_t i = 1; i < 31; i++) order2.bytes[i] = 0xff;
  order2.bytes[31] = 0x7f;
  const rct::key shifted = rct::addKeys(valid, order2);

  auto tx_with = [](std::vector<rct::key> key_images) {
    cryptonote::transaction tx;
    cryptonote::tx_extra_tx_key_image_proofs proofs;
    for (const auto &ki : key_images)
      proofs.proofs.push_back({rct::rct2ki(ki), crypto::signature{}});
    cryptonote::add_tx_key_image_proofs_to_tx_extra(tx.extra, proofs);
    return tx;
  };

  EXPECT_FALSE(master_nodes::tx_has_invalid_stake_key_image(cryptonote::transaction{}));  // not a stake
  EXPECT_FALSE(master_nodes::tx_has_invalid_stake_key_image(tx_with({valid})));
  EXPECT_TRUE(master_nodes::tx_has_invalid_stake_key_image(tx_with({shifted})));
  EXPECT_TRUE(master_nodes::tx_has_invalid_stake_key_image(tx_with({valid, shifted})));
  EXPECT_TRUE(master_nodes::tx_has_invalid_stake_key_image(tx_with({rct::identity()})));
}

TEST(master_nodes, stake_key_image_rule_activation)
{
  using cryptonote::hf;
  constexpr auto MAINNET = cryptonote::network_type::MAINNET;

  // The rule is tied to HF22 (a block version change), not to a master node revision.
  EXPECT_EQ(master_nodes::STAKE_KEY_IMAGE_RULE_REVISION, std::make_pair(hf::hf22, uint8_t{0}));

  // Mainnet: the rule starts exactly where HF22 starts (not scheduled yet: then never).
  const auto hf22_start = cryptonote::get_hard_fork_heights(MAINNET, hf::hf22).first;
  EXPECT_EQ(master_nodes::stake_key_image_rule_start_height(MAINNET), hf22_start);
  EXPECT_FALSE(master_nodes::stake_key_image_rule_active(MAINNET, 5'518'799));  // HF21 start
  if (hf22_start)
  {
    EXPECT_GT(*hf22_start, 5'518'799u);
    EXPECT_FALSE(master_nodes::stake_key_image_rule_active(MAINNET, *hf22_start - 1));
    EXPECT_TRUE(master_nodes::stake_key_image_rule_active(MAINNET, *hf22_start));
    EXPECT_TRUE(master_nodes::stake_key_image_rule_active(MAINNET, *hf22_start + 1'000'000));
  }
  else
  {
    EXPECT_FALSE(master_nodes::stake_key_image_rule_active(MAINNET, 100'000'000));
  }

  // No master node revision of HF21 on mainnet: HF21 runs at revision 0 until HF22.
  EXPECT_EQ(cryptonote::get_network_version_revision(MAINNET, 6'100'000).second, uint8_t{0});
  EXPECT_EQ(cryptonote::get_hard_fork_heights(MAINNET, hf::hf21_bulletproof_plus).first, std::optional<uint64_t>{5'518'799});

  // HF22 requires beldexd 7.0.5 in uptime proofs; HF21 still accepts 7.0.0.
  std::array<uint16_t, 3> hf22_min{}, hf21_min{};
  for (const auto &min : master_nodes::MIN_UPTIME_PROOF_VERSIONS)
  {
    if (hf22_min == std::array<uint16_t, 3>{} && std::make_pair(hf::hf22, uint8_t{0}) >= min.hardfork_revision)
      hf22_min = min.beldexd;
    if (hf21_min == std::array<uint16_t, 3>{} && std::make_pair(hf::hf21_bulletproof_plus, uint8_t{0}) >= min.hardfork_revision)
      hf21_min = min.beldexd;
  }
  EXPECT_EQ(hf22_min, (std::array<uint16_t, 3>{7, 0, 5}));
  EXPECT_EQ(hf21_min, (std::array<uint16_t, 3>{7, 0, 0}));

  // Testnet and devnet have no HF22: the rule never applies there.
  for (auto net : {cryptonote::network_type::TESTNET, cryptonote::network_type::DEVNET})
  {
    EXPECT_FALSE(master_nodes::stake_key_image_rule_start_height(net).has_value());
    EXPECT_FALSE(master_nodes::stake_key_image_rule_active(net, 100'000'000));
  }
}

// ---------------------------------------------------------------------------------------------------
// A 0 reward share must not move the outputs the checker looks at
// ---------------------------------------------------------------------------------------------------
namespace {

crypto::public_key expected_mn_output_key(const cryptonote::account_public_address &addr, uint64_t height, size_t index)
{
  // Same derivation as verify_coinbase_tx_output in master_node_list.cpp.
  const cryptonote::keypair gov_key = cryptonote::get_deterministic_keypair_from_height(height);
  crypto::key_derivation derivation;
  EXPECT_TRUE(crypto::generate_key_derivation(addr.m_view_public_key, gov_key.sec, derivation));
  crypto::public_key out;
  EXPECT_TRUE(crypto::derive_public_key(derivation, index, addr.m_spend_public_key, out));
  return out;
}

cryptonote::transaction build_pos_coinbase(const std::vector<master_nodes::payout_entry> &entries, uint64_t height)
{
  master_nodes::payout leader;
  crypto::secret_key unused;
  crypto::generate_keys(leader.key, unused);
  leader.payouts = entries;
  auto ctx = cryptonote::beldex_miner_tx_context::POS_block(cryptonote::network_type::MAINNET, leader, leader);
  cryptonote::transaction tx;
  EXPECT_TRUE(cryptonote::construct_miner_tx(height, 0, 1, 0, 0, tx, ctx, {}, cryptonote::hf::hf21_bulletproof_plus));
  return tx;
}

} // namespace

TEST(master_nodes, coinbase_puts_zero_shares_after_checked_outputs)
{
  constexpr uint64_t height = 6'100'001; // not a governance payout height
  cryptonote::account_base op, c1, c2;
  op.generate(); c1.generate(); c2.generate();
  const uint64_t SP = cryptonote::old::STAKING_PORTIONS;

  // Leader payout shares 6249999999, 0, 1: c1's share rounds down to 0.
  const uint64_t p1 = 1'000'000'000, p2 = 4'000'000'000;
  std::vector<master_nodes::payout_entry> entries = {
      {op.get_keys().m_account_address, SP - p1 - p2},
      {c1.get_keys().m_account_address, p1},
      {c2.get_keys().m_account_address, p2}};
  auto shares = cryptonote::distribute_reward_by_portions(entries, beldex::MN_REWARD_HF17_POS, true);
  ASSERT_EQ(shares, (std::vector<uint64_t>{beldex::MN_REWARD_HF17_POS - 1, 0, 1}));

  const cryptonote::transaction tx = build_pos_coinbase(entries, height);
  ASSERT_EQ(tx.vout.size(), 3u);
  // Non-zero shares first, in payout order, at the indexes the checker uses; the 0 share last.
  EXPECT_EQ(tx.vout[0].amount, beldex::MN_REWARD_HF17_POS - 1);
  EXPECT_EQ(tx.vout[1].amount, 1u);
  EXPECT_EQ(tx.vout[2].amount, 0u);
  EXPECT_EQ(var::get<cryptonote::txout_to_key>(tx.vout[0].target).key, expected_mn_output_key(op.get_keys().m_account_address, height, 0));
  EXPECT_EQ(var::get<cryptonote::txout_to_key>(tx.vout[1].target).key, expected_mn_output_key(c2.get_keys().m_account_address, height, 1));
  EXPECT_EQ(var::get<cryptonote::txout_to_key>(tx.vout[2].target).key, expected_mn_output_key(c1.get_keys().m_account_address, height, 2));

  // With no 0 share the coinbase keeps the payout order, as before the fix.
  std::vector<master_nodes::payout_entry> normal = {
      {op.get_keys().m_account_address, SP - 2 * p2},
      {c1.get_keys().m_account_address, p2},
      {c2.get_keys().m_account_address, p2}};
  const cryptonote::transaction tx2 = build_pos_coinbase(normal, height);
  ASSERT_EQ(tx2.vout.size(), 3u);
  EXPECT_EQ(var::get<cryptonote::txout_to_key>(tx2.vout[1].target).key, expected_mn_output_key(c1.get_keys().m_account_address, height, 1));
  EXPECT_EQ(var::get<cryptonote::txout_to_key>(tx2.vout[2].target).key, expected_mn_output_key(c2.get_keys().m_account_address, height, 2));
}
