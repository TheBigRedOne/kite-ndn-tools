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
 *
 * @author Zhongda Xia <xiazhongda@hit.edu.cn>
 */

#include "producer.hpp"

#include <ndn-cxx/encoding/block.hpp>
#include <ndn-cxx/interest-filter.hpp>
#include <ndn-cxx/kite/ack.hpp>
#include <ndn-cxx/kite/request.hpp>
#include <ndn-cxx/security/interest-signer.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/util/logger.hpp>

#include <cstring>

namespace ndn::kite::producer {

NDN_LOG_INIT(kite.producer);

// Original KitePullMobile::OnAssociation schedules SendTrace after 10 ms.
constexpr time::milliseconds ASSOCIATION_REQUEST_DELAY = 10_ms;
// Original StartNegotiation uses InterestLifetime 2000 ms and retries after 1 s.
constexpr time::milliseconds NEGOTIATION_INTEREST_LIFETIME = 2_s;
constexpr time::milliseconds NEGOTIATION_RETRY_INTERVAL = 1_s;
constexpr int TRACE_RETRY_THRESHOLD = 3;

Producer::Producer(Face& face, KeyChain& keyChain, const Options& options)
  : m_options(options)
  , m_face(face)
  , m_keyChain(keyChain)
  , m_scheduler(m_face.getIoContext())
{
}

void
Producer::start()
{
  m_registeredPrefix = m_face.setInterestFilter(
    producerPrefix(),
    [this] (const auto& filter, const auto& interest) { this->onInterest(filter, interest); },
    [] (const auto&, const auto& reason) {
      NDN_THROW(std::runtime_error("Failed to register prefix: " + reason));
    });

  m_isRunning = true;
  m_negotiationDone = true;
  if (m_nextSequence == 0) {
    m_nextSequence = 1;
  }

  if (!m_options.associationDriven) {
    sendTrace();
  }
}

void
Producer::stop()
{
  m_isRunning = false;
  m_negotiationInProgress = false;
  m_assocEvent.cancel();
  m_nextEvent.cancel();
  m_traceTimeoutEvent.cancel();
  m_negotiationTimeoutEvent.cancel();
  m_registeredPrefix.cancel();
}

void
Producer::sendKiteRequest()
{
  const uint64_t sequenceNumber = m_nextSequence++;

  Request req;
  req.setRvPrefix(m_options.rvPrefix);
  req.setProducerSuffix(m_options.producerSuffix);
  req.setSequenceNumber(sequenceNumber);
  req.setExpiration(m_options.lifetime);

  Interest interest;
  try {
    interest = req.makeInterest(m_keyChain,
                                security::signingByIdentity(producerPrefix()));
  }
  catch (const std::exception& e) {
    NDN_LOG_WARN("Failed to sign KITE Request for " << producerPrefix() << ": " << e.what());
    return;
  }
  interest.setInterestLifetime(m_options.lifetime);

  NDN_LOG_DEBUG("Sending KITE Request " << interest.getName());

  m_face.expressInterest(
    interest,
    [this] (const auto& i, const auto& d) { this->onAck(i, d); },
    [this] (const auto& i, const auto& n) { this->onNack(i, n); },
    [this] (const auto& i) { this->onTimeout(i); });
}

void
Producer::sendTrace()
{
  if (!m_isRunning || !m_negotiationDone || m_nextSequence == 0) {
    return;
  }

  sendKiteRequest();
  scheduleNextRequest();
  scheduleTraceTimeout();
}

void
Producer::onAssociation()
{
  if (!m_options.associationDriven || !m_isRunning) {
    return;
  }

  if (!m_negotiationDone) {
    NDN_LOG_INFO("Association completed during negotiation; restarting ISN negotiation");
    startNegotiation();
    return;
  }

  NDN_LOG_INFO("Association completed; scheduling KITE Request in "
               << ASSOCIATION_REQUEST_DELAY);
  m_assocEvent.cancel();
  m_assocEvent = m_scheduler.schedule(ASSOCIATION_REQUEST_DELAY, [this] {
    sendTrace();
  });
}

void
Producer::scheduleNextRequest()
{
  m_nextEvent.cancel();
  if (m_options.interval <= 0_ms) {
    return;
  }

  m_nextEvent = m_scheduler.schedule(m_options.interval, [this] {
    sendTrace();
  });
}

void
Producer::scheduleTraceTimeout()
{
  m_traceTimeoutEvent.cancel();
  m_traceTimeoutEvent = m_scheduler.schedule(m_options.lifetime, [this] {
    onTraceTimeout();
  });
}

void
Producer::onTraceTimeout()
{
  if (!m_isRunning) {
    return;
  }

  NDN_LOG_INFO("KITE Request timed out " << (m_nextSequence - 1));
  m_nextEvent.cancel();

  if (m_traceRetryCnt >= TRACE_RETRY_THRESHOLD) {
    m_traceRetryCnt = 0;
    m_nextSequence = 0;
    m_negotiationDone = false;
    NDN_LOG_INFO("Starting negotiation after KITE Request timed out 3 times");
    startNegotiation();
    return;
  }

  if (m_nextSequence > 0) {
    sendTrace();
  }
  ++m_traceRetryCnt;
}

void
Producer::startNegotiation()
{
  if (!m_isRunning || m_negotiationDone) {
    return;
  }

  m_negotiationTimeoutEvent.cancel();
  m_nextEvent.cancel();
  m_traceTimeoutEvent.cancel();

  Interest interest(negotiationPrefix());
  interest.setInterestLifetime(NEGOTIATION_INTEREST_LIFETIME);
  try {
    security::InterestSigner signer(m_keyChain);
    signer.makeSignedInterest(interest, security::signingByIdentity(producerPrefix()),
                              security::InterestSigner::WantNonce |
                              security::InterestSigner::WantTime);
  }
  catch (const std::exception& e) {
    NDN_LOG_WARN("Failed to sign negotiation Interest for " << producerPrefix()
                 << ": " << e.what());
    return;
  }

  NDN_LOG_INFO("Sending negotiation Interest " << interest.getName());
  m_negotiationInProgress = true;
  m_face.expressInterest(
    interest,
    [this] (const auto& i, const auto& d) { this->onNegotiationData(i, d); },
    [this] (const auto& i, const auto& n) { this->onNack(i, n); },
    [this] (const auto& i) { this->onTimeout(i); });

  m_negotiationTimeoutEvent = m_scheduler.schedule(NEGOTIATION_RETRY_INTERVAL, [this] {
    onNegotiationTimeout();
  });
}

void
Producer::onNegotiationTimeout()
{
  if (!m_isRunning || m_negotiationDone) {
    return;
  }

  NDN_LOG_INFO("Negotiation Interest timed out, retrying...");
  startNegotiation();
}

void
Producer::onInterest(const InterestFilter& filter, const Interest& interest)
{
  afterReceive(interest.getName());

  NDN_LOG_DEBUG("Received Interest " << interest.getName()
                << " under filter " << filter.getPrefix());

  auto data = std::make_shared<Data>(interest.getName());
  data->setContent(interest.wireEncode());
  try {
    m_keyChain.sign(*data, security::signingByIdentity(producerPrefix()));
  }
  catch (const std::exception& e) {
    NDN_LOG_WARN("Failed to sign Data for " << interest.getName() << ": " << e.what());
    return;
  }
  m_face.put(*data);
}

void
Producer::onAck(const Interest& interest, const Data& data)
{
  try {
    Ack ack(data);
    Request req(interest);
    if (!req.getSequenceNumber() || *req.getSequenceNumber() != m_nextSequence - 1) {
      NDN_LOG_INFO("Ignoring stale KITE Ack for " << interest.getName());
      return;
    }

    NDN_LOG_INFO("Received KITE Ack for " << req.getProducerPrefix());
    m_traceTimeoutEvent.cancel();
    m_negotiationTimeoutEvent.cancel();
    m_negotiationInProgress = false;
    m_traceRetryCnt = 0;
  }
  catch (const std::exception& e) {
    NDN_LOG_WARN("Malformed KITE Ack for " << interest.getName() << ": " << e.what());
  }
}

void
Producer::onNegotiationData(const Interest& interest, const Data& data)
{
  if (!m_negotiationInProgress) {
    NDN_LOG_DEBUG("Negotiation Data received but no negotiation is in process");
    return;
  }

  m_negotiationTimeoutEvent.cancel();
  m_negotiationInProgress = false;

  const Block& content = data.getContent();
  if (content.value_size() != sizeof(uint64_t)) {
    NDN_LOG_INFO("Invalid negotiation Data from RV, retrying negotiation...");
    startNegotiation();
    return;
  }

  uint64_t isn = 0;
  std::memcpy(&isn, content.value(), sizeof(isn));
  NDN_LOG_INFO("Negotiation done for " << interest.getName() << ", ISN=" << isn);
  m_negotiationDone = true;
  m_nextSequence = isn;
  sendTrace();
}

void
Producer::onNack(const Interest& interest, const lp::Nack& nack)
{
  NDN_LOG_WARN("KITE Interest " << interest.getName()
               << " NACKed, reason=" << nack.getReason());
}

void
Producer::onTimeout(const Interest& interest)
{
  NDN_LOG_DEBUG("KITE Interest " << interest.getName() << " timed out");
}

} // namespace ndn::kite::producer
