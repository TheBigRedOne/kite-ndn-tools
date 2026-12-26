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

#include "tools/kite/producer/producer.hpp"

#include "tests/test-common.hpp"
#include "tests/io-fixture.hpp"
#include "tests/key-chain-fixture.hpp"

#include <ndn-cxx/kite/ack.hpp>
#include <ndn-cxx/kite/request.hpp>
#include <ndn-cxx/prefix-announcement.hpp>
#include <ndn-cxx/security/interest-signer.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/util/dummy-client-face.hpp>

#include <cstring>

namespace ndn::kite::producer::tests {

using namespace ndn::tests;

class ProducerFixture : public IoFixture, public KeyChainFixture
{
protected:
  ProducerFixture()
  {
    options.rvPrefix = "/rv";
    options.producerSuffix = "/alice";
    options.interval = 100_ms;
    options.lifetime = 200_ms;
    m_keyChain.createIdentity("/rv/alice");
    m_keyChain.createIdentity("/rv");
  }

  std::optional<Interest>
  lastKiteRequest() const
  {
    for (auto it = face.sentInterests.rbegin(); it != face.sentInterests.rend(); ++it) {
      try {
        Request request(*it);
        return *it;
      }
      catch (const std::exception&) {
      }
    }
    return std::nullopt;
  }

  void
  satisfyLastRequest()
  {
    auto interest = lastKiteRequest();
    BOOST_REQUIRE(interest);
    PrefixAnnouncement pa;
    pa.setAnnouncedName("/rv/alice");
    pa.setExpiration(options.lifetime);
    Ack ack;
    ack.setPrefixAnnouncement(std::move(pa));
    face.receive(ack.makeData(*interest, m_keyChain, security::signingByIdentity("/rv")));
    this->advanceClocks(1_ms, 5_ms);
  }

  std::optional<Interest>
  lastNegotiationInterest() const
  {
    for (auto it = face.sentInterests.rbegin(); it != face.sentInterests.rend(); ++it) {
      const Name& name = it->getName();
      if (name.size() >= 2 && name.at(1) == Name::Component("negotiate")) {
        return *it;
      }
    }
    return std::nullopt;
  }

  void
  satisfyNegotiation(uint64_t isn)
  {
    auto interest = lastNegotiationInterest();
    BOOST_REQUIRE(interest);
    Data data(interest->getName());
    data.setFreshnessPeriod(0_ms);
    data.setContent({reinterpret_cast<const uint8_t*>(&isn), sizeof(isn)});
    m_keyChain.sign(data, security::signingByIdentity("/rv"));
    face.receive(data);
    this->advanceClocks(1_ms, 5_ms);
  }

  std::vector<uint64_t>
  collectRequestSeqs() const
  {
    std::vector<uint64_t> seqs;
    for (const auto& interest : face.sentInterests) {
      try {
        Request request(interest);
        seqs.push_back(*request.getSequenceNumber());
      }
      catch (const std::exception&) {
      }
    }
    return seqs;
  }

  bool
  hasRegisteredPrefix()
  {
    face.receive(*makeInterest("/rv/alice/file"));
    this->advanceClocks(1_ms, 10_ms);
    return !face.sentData.empty();
  }

protected:
  DummyClientFace face{m_io, m_keyChain, {true, true}};
  Options options;
};

BOOST_AUTO_TEST_SUITE(Kite)
BOOST_FIXTURE_TEST_SUITE(TestProducer, ProducerFixture)

BOOST_AUTO_TEST_CASE(PeriodicOnlySendsImmediately)
{
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 10_ms);

  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 1);
  BOOST_CHECK_EQUAL(seqs.front(), 1);

  this->advanceClocks(10_ms, 100_ms);
  seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 2);
  BOOST_CHECK_EQUAL(seqs.back(), 2);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(AssociationDrivenWaitsForEvent)
{
  options.associationDriven = true;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 20_ms);

  BOOST_CHECK(collectRequestSeqs().empty());
  BOOST_CHECK(hasRegisteredPrefix());

  producer.onAssociation();
  this->advanceClocks(1_ms, 9_ms);
  BOOST_CHECK(collectRequestSeqs().empty());

  this->advanceClocks(1_ms, 2_ms);
  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 1);
  BOOST_CHECK_EQUAL(seqs.front(), 1);
  BOOST_CHECK(hasRegisteredPrefix());

  producer.stop();
}

BOOST_AUTO_TEST_CASE(AssociationRefreshResumesFromTriggeredSend)
{
  options.associationDriven = true;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 1);

  this->advanceClocks(10_ms, 50_ms);
  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);

  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 2);
  BOOST_CHECK_EQUAL(seqs.back(), 2);

  this->advanceClocks(10_ms, 90_ms);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 2);

  this->advanceClocks(10_ms, 20_ms);
  seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 3);
  BOOST_CHECK_EQUAL(seqs.back(), 3);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(RepeatedAssociationDoesNotDuplicateRefreshChain)
{
  options.associationDriven = true;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  producer.onAssociation();
  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);

  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 1);
  BOOST_CHECK_EQUAL(seqs.front(), 1);

  this->advanceClocks(10_ms, 100_ms);
  seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 2);
  BOOST_CHECK_EQUAL(seqs.back(), 2);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(ZeroIntervalDisablesPeriodicRefresh)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 1);

  this->advanceClocks(10_ms, 150_ms);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 1);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(StopCancelsPendingAssociationAndRefresh)
{
  options.associationDriven = true;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  producer.stop();
  this->advanceClocks(1_ms, 20_ms);
  BOOST_CHECK(collectRequestSeqs().empty());

  producer.start();
  this->advanceClocks(1_ms, 5_ms);
  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 1);

  producer.stop();
  this->advanceClocks(10_ms, 200_ms);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 1);
}

BOOST_AUTO_TEST_CASE(AckCancelsMatchingTimeout)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 1);

  satisfyLastRequest();
  this->advanceClocks(10_ms, 400_ms);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 1);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(TimeoutRetriesWithNewSequence)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().front(), 1);

  this->advanceClocks(10_ms, options.lifetime);
  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 2);
  BOOST_CHECK_EQUAL(seqs.back(), 2);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(RetryThresholdStartsNegotiation)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 1);

  for (int i = 0; i < 3; ++i) {
    this->advanceClocks(10_ms, options.lifetime);
  }
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().size(), 4);

  this->advanceClocks(10_ms, options.lifetime);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 4);
  BOOST_REQUIRE(lastNegotiationInterest());

  producer.stop();
}

BOOST_AUTO_TEST_CASE(NegotiationContinuesFromIsn)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  for (int i = 0; i < 4; ++i) {
    this->advanceClocks(10_ms, options.lifetime);
  }
  BOOST_REQUIRE(lastNegotiationInterest());

  satisfyNegotiation(50);
  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE(!seqs.empty());
  BOOST_CHECK_EQUAL(seqs.back(), 50);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(LateAckDoesNotCancelCurrentTimeout)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  auto first = lastKiteRequest();
  BOOST_REQUIRE(first);

  this->advanceClocks(10_ms, options.lifetime);
  BOOST_REQUIRE_EQUAL(collectRequestSeqs().back(), 2);

  PrefixAnnouncement pa;
  pa.setAnnouncedName("/rv/alice");
  Ack ack;
  ack.setPrefixAnnouncement(std::move(pa));
  face.receive(ack.makeData(*first, m_keyChain, security::signingByIdentity("/rv")));
  this->advanceClocks(1_ms, 5_ms);

  this->advanceClocks(10_ms, options.lifetime);
  BOOST_CHECK_EQUAL(collectRequestSeqs().back(), 3);

  producer.stop();
}

BOOST_AUTO_TEST_CASE(RepeatedTimeoutEventsDoNotDuplicateRetry)
{
  options.associationDriven = true;
  options.interval = 0_ms;
  Producer producer(face, m_keyChain, options);
  producer.start();
  this->advanceClocks(1_ms, 5_ms);

  producer.onAssociation();
  this->advanceClocks(1_ms, 10_ms);
  this->advanceClocks(10_ms, options.lifetime);
  auto seqs = collectRequestSeqs();
  BOOST_REQUIRE_EQUAL(seqs.size(), 2);

  this->advanceClocks(1_ms, 5_ms);
  BOOST_CHECK_EQUAL(collectRequestSeqs().size(), 2);

  producer.stop();
}

BOOST_AUTO_TEST_SUITE_END() // TestProducer
BOOST_AUTO_TEST_SUITE_END() // Kite

} // namespace ndn::kite::producer::tests
