/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import { type Request, type Response } from 'express'
import * as db from '../data/mongodb'
import { challenges } from '../data/datacache'

export function trackOrder () {
  return (req: Request, res: Response) => {
    // Truncate id to avoid unintentional RCE
    const rawId = String(req.params.id)
    const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? rawId.replace(/[^\w-]+/g, '') : utils.trunc(rawId, 60)

    // Keep challenge behavior but avoid reflecting unencoded user input in responses
    challengeUtils.solveIf(challenges.reflectedXssChallenge, () => { return utils.contains(id, '<iframe src="javascript:alert(`xss`)">') })
    db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
      const result = utils.queryResultToJson(order)
      challengeUtils.solveIf(challenges.noSqlOrdersChallenge, () => { return result.data.length > 1 })
      if (result.data[0] === undefined) {
        // Do not return attacker-controlled raw input as HTML-capable content; encode/neutralize it for clients
        // Preserve the original orderId value in a safe field `displayOrderId` which clients must treat as text
        result.data[0] = { orderId: id, displayOrderId: utils.encodeForHTML(id) }
      }
      res.json(result)
    }, () => {
      res.status(400).json({ error: 'Wrong Param' })
    })
  }
}
