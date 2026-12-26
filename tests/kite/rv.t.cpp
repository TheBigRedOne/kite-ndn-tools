/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2015-2026, Harbin Institute of Technology,
 *                          Regents of the University of California.
 *
 * This file is part of ndn-tools (Named Data Networking Essential Tools).
 * See AUTHORS.md for complete list of ndn-tools authors and contributors.
 *
 * ndn-tools is free software: you can redistribute it and/or modify it under the terms
 * of the GNU General Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 *
 * ndn-tools is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
 * without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
 * PURPOSE.  See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * ndn-tools, e.g., in COPYING.md file.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "tools/kite/rv/rv.hpp"

#include "tests/test-common.hpp"
#include "tests/io-fixture.hpp"
#include "tests/key-chain-fixture.hpp"

#include <ndn-cxx/kite/ack.hpp>
#include <ndn-cxx/kite/request.hpp>
#include <ndn-cxx/security/interest-signer.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/util/dummy-client-face.hpp>

#include <cstring>
#include <filesystem>
#include <fstream>

namespace ndn::kite::rv::tests {

using namespace ndn::tests;

class RvFixture : public IoFixture, public KeyChainFixture
{
protected:
  RvFixture()
  {
    m_keyChain.createIdentity("/rv");
    m_keyChain.createIdentity("/rv/alice");

    m_configPath = std::filesystem::temp_directory_path() / "kite-rv-validator.conf";
    std::ofstream out(m_configPath);
    out << R"CONF(
rule
{
  id "kite-any"
  for interest
  checker
  {
    type customized
    sig-type ecdsa-sha256
    key-locator
    {
      type name
      regex ^<>+
    }
  }
}
trust-anchor
{
  type any
}
)CONF";
  }

  ~RvFixture()
  {
    std::error_code ec;
    std::filesystem::remove(m_configPath, ec);
  }

  Interest
  makeNegotiationInterest()
  {
    Interest interest(Name("/rv/negotiate/alice"));
    interest.setInterestLifetime(2_s);
    security::InterestSigner signer(m_keyChain);
    signer.makeSignedInterest(interest, security::signingByIdentity("/rv/alice"));
    return interest;
  }

  Interest
  makeTraceRequest(uint64_t seq)
  {
    Request req;
    req.setRvPrefix("/rv");
    req.setProducerSuffix("/alice");
    req.setSequenceNumber(seq);
    req.setExpiration(1_s);
    return req.makeInterest(m_keyChain, security::signingByIdentity("/rv/alice"));
  }

protected:
  DummyClientFace face{m_io, m_keyChain, {true, true}};
  std::filesystem::path m_configPath;
};

BOOST_AUTO_TEST_SUITE(Kite)
BOOST_FIXTURE_TEST_SUITE(TestRv, RvFixture)

BOOST_AUTO_TEST_CASE(NegotiationAllocatesIsn)
{
  Options options;
  options.prefixes = {"/rv"};
  options.validatorConfigFile = m_configPath.string();
  Rv rv(face, m_keyChain, options);
  rv.start();
  this->advanceClocks(1_ms, 10_ms);

  face.receive(makeNegotiationInterest());
  this->advanceClocks(1_ms, 20_ms);

  BOOST_REQUIRE_EQUAL(face.sentData.size(), 1);
  BOOST_CHECK_EQUAL(face.sentData.front().getContent().value_size(), sizeof(uint64_t));

  uint64_t isn = 0;
  std::memcpy(&isn, face.sentData.front().getContent().value(), sizeof(isn));
  BOOST_CHECK_GT(isn, 0);

  rv.stop();
}

BOOST_AUTO_TEST_CASE(RequestBelowIsnIsIgnored)
{
  Options options;
  options.prefixes = {"/rv"};
  options.validatorConfigFile = m_configPath.string();
  Rv rv(face, m_keyChain, options);
  rv.start();
  this->advanceClocks(1_ms, 10_ms);

  face.receive(makeNegotiationInterest());
  this->advanceClocks(1_ms, 20_ms);
  BOOST_REQUIRE_EQUAL(face.sentData.size(), 1);

  uint64_t isn = 0;
  std::memcpy(&isn, face.sentData.front().getContent().value(), sizeof(isn));
  face.sentData.clear();

  face.receive(makeTraceRequest(isn - 1));
  this->advanceClocks(1_ms, 20_ms);
  BOOST_CHECK(face.sentData.empty());

  face.receive(makeTraceRequest(isn));
  this->advanceClocks(1_ms, 20_ms);
  BOOST_REQUIRE_EQUAL(face.sentData.size(), 1);
  BOOST_CHECK_NO_THROW(Ack(face.sentData.front()));

  rv.stop();
}

BOOST_AUTO_TEST_SUITE_END() // TestRv
BOOST_AUTO_TEST_SUITE_END() // Kite

} // namespace ndn::kite::rv::tests
