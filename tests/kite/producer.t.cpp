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

#include <ndn-cxx/kite/request.hpp>
#include <ndn-cxx/util/dummy-client-face.hpp>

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

  this->advanceClocks(10_ms, 300_ms);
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

BOOST_AUTO_TEST_SUITE_END() // TestProducer
BOOST_AUTO_TEST_SUITE_END() // Kite

} // namespace ndn::kite::producer::tests
