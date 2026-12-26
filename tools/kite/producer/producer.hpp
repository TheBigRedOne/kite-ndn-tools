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

#ifndef NDN_TOOLS_KITE_PRODUCER_HPP
#define NDN_TOOLS_KITE_PRODUCER_HPP

#include "core/common.hpp"

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/lp/nack.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/util/scheduler.hpp>
#include <ndn-cxx/util/signal.hpp>

namespace ndn::kite::producer {

/// Options for Producer.
struct Options
{
  Name rvPrefix;                         ///< RV prefix to announce under
  PartialName producerSuffix;            ///< producer suffix under rvPrefix
  time::milliseconds interval{1000};     ///< Request retransmission interval; 0 disables periodic refresh
  time::milliseconds lifetime{1000};     ///< Trace lifetime and PrefixAnnouncement expiration
  bool associationDriven{false};         ///< Wait for association events before sending Requests
};

/**
 * @brief KITE mobile producer.
 *
 * On start(), registers an InterestFilter on `<rvPrefix>/<producerSuffix>` so
 * the producer can serve incoming consumer Interests with an echo-back Data
 * signed by its own identity.
 *
 * In the default periodic-only mode, start() immediately sends a KITE Request
 * and retransmits it every Options::interval milliseconds.
 *
 * In association-driven mode, start() registers the prefix and waits for
 * onAssociation(). Each association event schedules a Request after 10 ms.
 * Periodic refresh, if Options::interval is non-zero, is scheduled from each
 * actual Request transmission.
 *
 * A Request that is not acknowledged within Options::lifetime is retried with
 * a new sequence number. After three retries, the producer recovers by ISN
 * negotiation with the RV.
 */
class Producer : noncopyable
{
public:
  Producer(Face& face, KeyChain& keyChain, const Options& options);

  /// Emitted on every received consumer Interest (Name passed in).
  signal::Signal<Producer, Name> afterReceive;

  /**
   * @brief Register the prefix filter and, unless association-driven mode is
   *        enabled, send the first KITE Request and start the retransmission loop.
   * @note Non-blocking; caller must drive face.processEvents().
   */
  void
  start();

  /// Cancel pending association/refresh/timeout events, the InterestFilter, and stop.
  void
  stop();

  /// Send one KITE Request immediately; does not affect the periodic schedule.
  void
  sendKiteRequest();

  /**
   * @brief Notify the producer that association with an AP has completed.
   *
   * Effective only in association-driven mode after start(). Schedules a KITE
   * Request after the original 10 ms association delay. A later association
   * replaces any still-pending association delay.
   */
  void
  onAssociation();

private:
  Name
  producerPrefix() const
  {
    return Name(m_options.rvPrefix).append(m_options.producerSuffix);
  }

  Name
  negotiationPrefix() const
  {
    return Name(m_options.rvPrefix).append("negotiate").append(m_options.producerSuffix);
  }

  void
  sendTrace();

  void
  startNegotiation();

  void
  onTraceTimeout();

  void
  onNegotiationTimeout();

  void
  onInterest(const InterestFilter& filter, const Interest& interest);

  void
  onAck(const Interest& interest, const Data& data);

  void
  onNegotiationData(const Interest& interest, const Data& data);

  void
  onNack(const Interest& interest, const lp::Nack& nack);

  void
  onTimeout(const Interest& interest);

  void
  scheduleNextRequest();

  void
  scheduleTraceTimeout();

private:
  const Options& m_options;
  Face& m_face;
  KeyChain& m_keyChain;
  RegisteredPrefixHandle m_registeredPrefix;
  Scheduler m_scheduler;
  scheduler::ScopedEventId m_nextEvent;
  scheduler::ScopedEventId m_assocEvent;
  scheduler::ScopedEventId m_traceTimeoutEvent;
  scheduler::ScopedEventId m_negotiationTimeoutEvent;
  uint64_t m_nextSequence = 1;
  int m_traceRetryCnt = 0;
  bool m_negotiationDone = true;
  bool m_negotiationInProgress = false;
  bool m_isRunning = false;
};

} // namespace ndn::kite::producer

#endif // NDN_TOOLS_KITE_PRODUCER_HPP
