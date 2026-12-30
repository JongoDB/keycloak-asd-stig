<#-- stig-extensions X.509 step: the card passed every check but no account uses it, and the deployment, the realm and the
     client allow a card claim. "Ask for access" goes to the client's own request page with the claim id only (never the
     card's number); "Sign in another way" posts back to this step, which goes on to the realm's other methods, as before. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("stigCardNoAccountTitle")}
    <#elseif section = "form">
        <p id="stig-card-no-account-intro">${msg("stigCardNoAccountIntro", cardClaimApp)}</p>
        <div id="kc-form-buttons" class="${properties.kcFormGroupClass!}">
            <a id="stig-card-claim-request" class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
               href="${cardClaimUrl}">${msg("stigCardNoAccountRequest", cardClaimApp)}</a>
        </div>
        <p id="stig-card-no-account-note">${msg("stigCardNoAccountNote")}</p>
        <#if cardOther>
        <form id="stig-card-other" action="${url.loginAction}" method="post">
            <input class="${properties.kcButtonClass!} pf-m-link"
                   name="cancel" id="kc-card-other" type="submit" value="${msg("stigCardSignInOther")}"/>
        </form>
        </#if>
    </#if>
</@layout.registrationLayout>
