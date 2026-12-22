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

import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import type * as publicKeyInfo from "./interfaces/IPublicKeyInfo";

// A detached key can accompany documents in the same container. Container
// identity is internal and never inferred from an untrusted JSON property.
export class CompanionKeys {
    readonly raw: Map<string, Set<string>> = new Map<string, Set<string>>();
    readonly chargePoint: publicKeyInfo.IPublicKey[] = [];
    documents: number = 0;
}

export class CompanionScopes {
    private readonly root = new CompanionKeys();
    private readonly owners = new WeakMap<object, CompanionKeys>();

    public of(file: chargyInterfaces.IFileInfo): CompanionKeys {
        return (file.data && this.owners.get(file.data)) ?? this.root;
    }

    public attach<T extends Uint8Array | ArrayBuffer | undefined>(data: T, owner: CompanionKeys): T {
        if (data) this.owners.set(data, owner);
        return data;
    }
}
