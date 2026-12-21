import type {
    Chargy,
    I18NDictionary,
    LanguageStrings,
    IValidationRules,
    URLResolver,
    SignedJSONMessage,
    IDocumentPublicKey,
    IDCCTrustPolicy
} from "@open-charging-cloud/chargy-core";

type ChargyConstructorArguments = ConstructorParameters<typeof Chargy>;

type ChargyConstructor = new (...args: ChargyConstructorArguments) => Chargy;

type CreateTestChargyOptions = {
    i18n?:            I18NDictionary;
    uiLanguages?:     LanguageStrings;
    validationRules?: IValidationRules;
    resolveURLs?:     boolean;
    urlResolver?:     URLResolver;
    evPublicKeys?:    readonly IDocumentPublicKey[];
    dccTrust?:        IDCCTrustPolicy | null;
};

export function createTestChargy(ChargyClass: ChargyConstructor,
                                 options:     CreateTestChargyOptions = {}): Chargy
{

    return new ChargyClass(
        options.i18n            ?? {},
        options.uiLanguages     ?? [ "en" ],
        options.validationRules,
        options.resolveURLs,
        options.urlResolver,
        options.evPublicKeys,
        options.dccTrust
    );

}

export function parseI18NDictionary(json: string): I18NDictionary {
    const parsed: unknown = JSON.parse(json);
    return parsed as I18NDictionary;
}

export function parseValidationRules(json: string): IValidationRules {
    const parsed: unknown = JSON.parse(json);
    return parsed as IValidationRules;
}

export function parseJSONRecord(json: string): Record<string, unknown> {
    const parsed: unknown = JSON.parse(json);
    return parsed as Record<string, unknown>;
}

export function parseSignedJSONMessage(json: string): SignedJSONMessage {
    const parsed: unknown = JSON.parse(json);
    return parsed as SignedJSONMessage;
}
