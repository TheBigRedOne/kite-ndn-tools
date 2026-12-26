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

#include "rv.hpp"

#include <ndn-cxx/encoding/block-helpers.hpp>
#include <ndn-cxx/kite/ack.hpp>
#include <ndn-cxx/kite/request.hpp>
#include <ndn-cxx/prefix-announcement.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/util/logger.hpp>
#include <ndn-cxx/util/random.hpp>

#include <cstring>
#include <limits>
#include <optional>

namespace ndn::kite::rv {

NDN_LOG_INIT(kite.rv);

Rv::Rv(Face& face, KeyChain& keyChain, const Options& options)
  : m_options(options)
  , m_face(face)
  , m_keyChain(keyChain)
  , m_validator(face)
{
  m_validator.load(m_options.validatorConfigFile);
}

void
Rv::start()
{
  // Do not inherit this application route into longer names. With the default
  // CHILD_INHERIT flag, BestRoute selects the cost-0 RV face for /rv/alice
  // ahead of the cost-2048 KITE prefix-announcement nexthop.
  m_registeredPrefix = m_face.setInterestFilter(
    m_options.prefixes[0],
    [this] (const auto&, const auto& interest) { this->onInterest(interest); },
    [] (const auto&, const auto& reason) {
      NDN_THROW(std::runtime_error("Failed to register prefix: " + reason));
    },
    security::SigningInfo(),
    nfd::ROUTE_FLAGS_NONE);
}

void
Rv::stop()
{
  m_registeredPrefix.cancel();
}

void
Rv::onInterest(const Interest& interest)
{
  afterReceive(interest.getName());

  m_validator.validate(interest,
                       [this] (const auto& i) { this->onValidationSuccess(i); },
                       [this] (const auto& i, const auto& e) { this->onValidationFailure(i, e); });
}

bool
Rv::handleNegotiation(const Interest& interest)
{
  const Name& name = interest.getName();
  const Name& rvPrefix = m_options.prefixes[0];
  if (!rvPrefix.isPrefixOf(name) || name.size() <= rvPrefix.size()) {
    return false;
  }
  if (name.at(static_cast<ssize_t>(rvPrefix.size())) != Name::Component("negotiate")) {
    return false;
  }

  size_t end = name.size();
  if (end > 0 && name.at(-1).type() == tlv::ParametersSha256DigestComponent) {
    --end;
  }
  if (end <= rvPrefix.size() + 1) {
    NDN_LOG_WARN("Malformed negotiation Interest " << name);
    return true;
  }

  m_isn = 1 + (ndn::random::getRandomNumberEngine()() % std::numeric_limits<uint32_t>::max());

  Data data(name);
  data.setFreshnessPeriod(0_ms);
  data.setContent(ndn::makeBinaryBlock(tlv::Content,
                                       {reinterpret_cast<const uint8_t*>(&m_isn), sizeof(m_isn)}));
  try {
    m_keyChain.sign(data, security::signingByIdentity(rvPrefix));
    m_face.put(data);
    NDN_LOG_INFO("Negotiation reply for " << name << ", ISN=" << m_isn);
  }
  catch (const std::exception& e) {
    NDN_LOG_ERROR("Failed to send negotiation Data for " << name << ": " << e.what());
  }
  return true;
}

void
Rv::onValidationSuccess(const Interest& interest)
{
  NDN_LOG_DEBUG("KITE Interest verified: " << interest.getName());

  if (handleNegotiation(interest)) {
    return;
  }

  std::optional<Request> req;
  try {
    req.emplace(interest);
  }
  catch (const std::invalid_argument& e) {
    NDN_LOG_WARN("Malformed KITE Request " << interest.getName() << ": " << e.what());
    return;
  }

  if (req->getSequenceNumber() && *req->getSequenceNumber() < m_isn) {
    NDN_LOG_ERROR("Invalid sequence number, ignoring " << interest.getName());
    return;
  }

  PrefixAnnouncement pa;
  pa.setAnnouncedName(req->getProducerPrefix());
  if (req->getExpiration()) {
    NDN_LOG_DEBUG("Request expiration=" << req->getExpiration()->count() << "ms");
    pa.setExpiration(*req->getExpiration());
  }
  else {
    pa.setExpiration(1_s);
  }

  Ack ack;
  ack.setPrefixAnnouncement(std::move(pa));

  try {
    m_face.put(ack.makeData(interest, m_keyChain,
                            security::signingByIdentity(m_options.prefixes[0])));
  }
  catch (const std::exception& e) {
    NDN_LOG_ERROR("Failed to send KITE Ack for " << interest.getName() << ": " << e.what());
  }
}

void
Rv::onValidationFailure(const Interest& interest, const security::ValidationError& error)
{
  NDN_LOG_DEBUG("KITE Request validation failed: " << interest.getName() << " error=" << error);
}

} // namespace ndn::kite::rv
