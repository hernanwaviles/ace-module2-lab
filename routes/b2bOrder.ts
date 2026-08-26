/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function validateOrderLines (orderLinesData: string): void {
  let decoded = orderLinesData
  try {
    decoded = decoded
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
      .replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
  } catch (e) {
    throw new Error('Invalid escape sequence detected')
  }

  const normalized = decoded.toLowerCase().replace(/[^a-z]/g, '')

  const forbiddenWords = [
    'this',
    'constructor',
    'prototype',
    'proto',
    'process',
    'require',
    'global',
    'function',
    'eval',
    'exec',
    'spawn',
    'import',
    'mainmodule',
    'childprocess',
    'string',
    'fromcharcode',
    'fromcodepoint',
    'charat',
    'charcodeat',
    'codepointat',
    'source',
    'tostring',
    'valueof',
    'concat',
    'slice',
    'substr',
    'substring',
    'split',
    'join',
    'reverse',
    'replace',
    'object',
    'array',
    'module',
    'buffer',
    'console',
    'webassembly',
    'error',
    'promise',
    'exports',
    'filename',
    'dirname'
  ]

  for (const word of forbiddenWords) {
    if (normalized.includes(word)) {
      throw new Error('Blocked potential sandbox escape.')
    }
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        validateOrderLines(orderLinesData)
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
