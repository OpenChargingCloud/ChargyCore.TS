/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Koblitz 224-bit curve secp224k1 (SEC 2 v2.0 Section 2.6.1), used for
 * verifying legacy ChargePoint and Alfen charging data.
 *
 * Backed by @noble/curves' audited short-Weierstrass group arithmetic.
 * Signing and key-generation helpers are intentionally omitted because this
 * legacy curve is supported strictly for signature verification.
 */

import { weierstrass } from "@noble/curves/abstract/weierstrass.js";

const SECP224K1_P  = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffeffffe56d");
const SECP224K1_N  = BigInt("0x010000000000000000000000000001dce8d2ec6184caf0a971769fb1f7");
const SECP224K1_GX = BigInt("0xa1455b334df099df30fc28a169a467e9e47075a90f7e650eb6b7a45c");
const SECP224K1_GY = BigInt("0x7e089fed7fba344282cafbd6f7e319f7c0b0bd59e2ca4bdb556d61a5");

const secp224k1Point = weierstrass({
    p:  SECP224K1_P,
    n:  SECP224K1_N,
    h:  BigInt(1),
    a:  BigInt(0),
    b:  BigInt(5),
    Gx: SECP224K1_GX,
    Gy: SECP224K1_GY
});

export class secp224k1 {

    /**
     * Verifies a secp224k1 ECDSA signature against a pre-truncated hash integer
     * (225-bit `hash`, as produced by `SHA-256 >> 31` for ChargePoint/Alfen).
     *
     * Throws on out-of-range signature components `r` or `s`; returns `false`
     * fail-closed for any off-curve public key or non-matching signature.
     */
    public validate(hash:        bigint,
                    signatureR:  bigint,
                    signatureS:  bigint,
                    PublicKey:   Array<bigint>): boolean
    {

        if (signatureR <= 0n || signatureR >= SECP224K1_N)
            throw new Error("Invalid R");

        if (signatureS <= 0n || signatureS >= SECP224K1_N)
            throw new Error("Invalid S");

        if (!this.isOnCurve(PublicKey))
            return false;

        const x = PublicKey[0];
        const y = PublicKey[1];

        if (x === undefined || y === undefined)
            return false;

        try
        {
            const Fn = secp224k1Point.Fn;
            const Q  = secp224k1Point.fromAffine({ x, y });
            Q.assertValidity();

            const w  = Fn.inv(signatureS);
            const u1 = Fn.mul(Fn.create(hash), w);
            const u2 = Fn.mul(signatureR, w);

            const p1 = u1 === 0n ? secp224k1Point.ZERO : secp224k1Point.BASE.multiplyUnsafe(u1);
            const p2 = u2 === 0n ? secp224k1Point.ZERO : Q.multiplyUnsafe(u2);
            const R  = p1.add(p2);

            if (R.equals(secp224k1Point.ZERO))
                return false;

            return Fn.create(R.toAffine().x) === signatureR;
        }
        catch
        {
            return false;
        }

    }

    /**
     * Checks whether `(x, y)` is a reduced, valid point on secp224k1
     * (`y^2 == x^3 + 5 (mod p)`).
     */
    public isOnCurve(point: Array<bigint>): boolean
    {

        const x = point[0];
        const y = point[1];

        if (x === undefined || y === undefined)
            return false;

        if (x < 0n || x >= SECP224K1_P ||
            y < 0n || y >= SECP224K1_P)
        {
            return false;
        }

        try
        {
            secp224k1Point.fromAffine({ x, y }).assertValidity();
            return true;
        }
        catch
        {
            return false;
        }

    }

}
