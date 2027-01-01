import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {describe,expect,test} from 'vitest';
import {readLiveSessionDocument,verifyLiveSessionAuthority,verifyLiveSessionTransition,type ILiveCPOAuthority} from '../src/LiveSessionContinuity';
import {canonicalJSONBytes} from '../src/interfaces/CryptoUtils';
const file=(name:string):string=>readFileSync(new URL('./fixtures/POILive/'+name+'.json',import.meta.url),'utf8');
const now=Date.parse('2026-11-01T00:16:21Z');
describe('Original live-session continuity',()=>{
    test('validates the genuine cumulative sequence from zero through start/intermediate/end',()=>{
        const names=['00-waiting','01-start','02-intermediate','03-completed'];
        expect(readLiveSessionDocument(file(names[0]??''),now).readings).toHaveLength(0);
        for(let i=1;i<names.length;i++)expect(verifyLiveSessionTransition(file(names[i-1]??''),file(names[i]??''),now).readings).toHaveLength(i);
    });
    test('neither mutated payloads nor imported verification flags can replace original signature checks',()=>{
        const changed=JSON.parse(file('01-start')) as Record<string,unknown>;
        changed['lastUpdated']='2026-11-01T00:05:02Z';changed['signatureVerification']={status:'allValid'};
        expect(()=>verifyLiveSessionTransition(file('00-waiting'),JSON.stringify(changed),now)).toThrow();
    });
    test('a genuine newer document is not a valid update of an unrelated predecessor',()=>{
        expect(()=>verifyLiveSessionTransition(file('00-waiting'),file('02-intermediate'),now)).toThrow(/predecessor/);
    });
    test('future documents and unsupported reference pipelines fail explicitly',()=>{
        expect(()=>readLiveSessionDocument(file('00-waiting'),0)).toThrow(/future/);
        const changed=JSON.parse(file('00-waiting')) as Record<string,unknown>;changed['docRefIdGeneration']=['MD5','hex'];
        expect(()=>readLiveSessionDocument(JSON.stringify(changed),now)).toThrow();
    });
});

describe('Documents that the operator of a fixture signs again',()=>{
    interface LiveDocument { lastUpdated:string;updates?:string;signatures?:unknown;chargingStationOperator:{publicKeys:unknown};
        signedMeterValues?:{values:string[]} }
    // The keys of the fixtures come from such seeds as well.
    const signer=(seed:number):{key:{algorithm:string;encodings:string[];value:string;keyUsage:string[]};sign:(json:object)=>object}=>{
        const secret=createPrivateKey({format:'der',type:'pkcs8',
            key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,seed)])});
        const spki=createPublicKey(secret).export({format:'der',type:'spki'});
        return {
            key:{algorithm:'EdDSA-Ed25519',encodings:['raw','hex'],value:spki.subarray(-32).toString('hex'),keyUsage:['signCTRs']},
            sign:json=>({keyId:createHash('sha256').update(spki).digest('hex'),algorithm:'EdDSA-Ed25519',
                signedData:{excludedProperties:['signatures']},encodings:['hex'],value:sign(null,canonicalJSONBytes(json),secret).toString('hex')})
        };
    };
    /** The next document after the previous one, signed with the keys of these seeds. */
    const follow=(previous:string,seeds:number[],readings?:(values:string[])=>string[]):string=>{
        const {json,reference}=readLiveSessionDocument(previous,now);
        const {signatures:_,...next}=structuredClone(json) as unknown as LiveDocument;
        next.lastUpdated=new Date(Date.parse(next.lastUpdated)+1000).toISOString();
        next.updates=reference.toUpperCase();
        next.chargingStationOperator.publicKeys=seeds.map(seed=>signer(seed).key);
        if(readings&&next.signedMeterValues)next.signedMeterValues.values=readings(next.signedMeterValues.values);
        return JSON.stringify({...next,signatures:seeds.map(seed=>signer(seed).sign(next))});
    };
    const authority=(...seeds:number[]):ILiveCPOAuthority=>({evseId:'DE*POI*E1*1',chargingStationId:'DE*POI*S1',operatorId:'DE*POI',
        keys:seeds.map(seed=>signer(seed).key)});
    const before=follow(file('02-intermediate'),[161]);

    test('received readings cannot disappear, change their order or be replaced',()=>{
        const transition=(readings:(values:string[])=>string[]):number=>verifyLiveSessionTransition(before,follow(before,[161],readings),now).readings.length;
        let kept:string[]=[];
        expect(transition(values=>kept=values)).toBe(2);
        expect(transition(values=>[...values,'OCMF|a|b'])).toBe(3);
        for(const readings of [[],kept.slice(0,1),kept.slice(1),[...kept].reverse(),['OCMF|a|b',...kept],[...kept.slice(0,1),'OCMF|a|b']])
            expect(()=>transition(()=>readings)).toThrow(/removed, reordered or replaced/);
        expect(()=>transition(values=>[...values,...values])).toThrow(/Duplicate/);
    });
    test('only the key of the operator is authorized',()=>{
        expect(verifyLiveSessionAuthority(before,authority(161),undefined,now).readings).toHaveLength(2);
        // A valid signature of somebody else.
        const forged=follow(before,[199]);
        expect(readLiveSessionDocument(forged,now).readings).toHaveLength(2);
        expect(()=>verifyLiveSessionAuthority(forged,authority(161),undefined,now)).toThrow(/not authorized/);
        for(const change of [{operatorId:'FOREIGN'},{evseId:'FOREIGN'},{chargingStationId:'FOREIGN'},
            {keys:authority(161).keys.map(key=>({...key,keyUsage:['priceStatements']}))}])
            expect(()=>verifyLiveSessionAuthority(before,{...authority(161),...change},undefined,now)).toThrow();
    });
    test('an old key has to introduce the new one',()=>{
        const both=authority(161,162),bridge=follow(before,[161,162]),after=follow(bridge,[162]),direct=follow(before,[162]);
        expect(verifyLiveSessionAuthority(bridge,both,before,now).readings).toHaveLength(2);
        expect(verifyLiveSessionAuthority(after,both,bridge,now).readings).toHaveLength(2);
        expect(()=>verifyLiveSessionAuthority(direct,both,before,now)).toThrow(/co-signature/);
        expect(()=>verifyLiveSessionTransition(before,direct,now)).toThrow(/key changed/);
        expect(()=>verifyLiveSessionAuthority(bridge,authority(161),before,now)).toThrow();
    });
    test('refuses documents of another shape',()=>{
        for(const change of [{signedMeterValues:null},{signatures:[]},{signatures:null},{'@context':['https://open.charging.cloud/contexts/chargeTransparency/live/link/1.0']},
            {docRefIdGeneration:null},{lastUpdated:''}])
            expect(()=>readLiveSessionDocument(JSON.stringify({...JSON.parse(before) as object,...change}),now),JSON.stringify(change)).toThrow();
    });
});
