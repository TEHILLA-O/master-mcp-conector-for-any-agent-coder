"""Consumer-protection and compliance checks for an app the agent builds or reviews.

These are engineering checks. They do not state a fine, a statute's penalty, or a legal conclusion.
"""

from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="compliance.privacy-policy-present",
        family="compliance",
        summary="An app that collects or processes personal data ships with a privacy policy the person can open.",
        applies_when="Web, frontend, and API apps that collect or process personal data.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "Detect a signup, a contact form, an account, or any other collection of personal data.",
            "Require a privacy policy document in the product, linked from signup and from the footer or settings.",
            "Block the release check when the link is missing or the document is a placeholder.",
            "Log the check as pass or fail with the route that was examined. Do not log personal data from the form.",
            "Verify the privacy policy is a real, reachable page, linked from the app, the footer, and signup. A missing page, a 404, or placeholder copy fails the pre launch check.",
            "Link the privacy policy before any personal data is collected, including the first form, waitlist, contact, signup, and checkout. A collection screen with no privacy policy link fails the pre launch check.",
            "The privacy policy is written in clear language and matches the product's actual collection, sharing, and retention. Placeholder, outdated, or contradictory copy fails the check.",
        ],
        recommended=[
            "Keep the policy URL stable so an existing user can find the version they were shown.",
            "Related: UK GDPR, GDPR, and ICO transparency expect a privacy notice a person can open. CCPA and CPRA expect a posted notice at collection. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A production signup with no privacy policy link.",
            "A link to a document that says TODO.",
            "A footer with no privacy policy link on a site that collects personal data.",
            "A contact or waitlist form that collects an email with no privacy policy link on that screen.",
        ],
        verification=[
            "A test or a review that the signup and the footer resolve a non-empty privacy policy."
        ],
        evidence=["The URL that was checked and the result of the test or review."],
        references=[
            "A privacy policy is the disclosure surface for the collection and processor checks in this family.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.privacy-collection-disclosure",
        family="compliance",
        summary="The privacy policy names the personal data the app actually collects.",
        applies_when="Apps that collect account, contact, device, or user-content data.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "List the categories the code collects (account identifiers, contact details, content, device data, payment references).",
            "Compare that list with the privacy policy. Every category the code collects is named in the policy.",
            "Do not ship a collection path the policy does not mention. Remove the collection or update the policy before release.",
            "Record the comparison in review. Do not paste user records into the note.",
            "Inventory personal data collected in forms, auth, analytics, and database models, and confirm the privacy policy names each category the code actually collects.",
        ],
        recommended=[
            "Regenerate the comparison when a new field is added to a form or an analytics call.",
            "Related: FTC privacy cases often turn on a gap between the policy and the product. UK GDPR, GDPR, and CCPA or CPRA notices need the same match. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A policy that says the app collects nothing while the form stores an email and a profile.",
            "A privacy policy that never says the app collects user data while signup, auth, or analytics store it.",
        ],
        verification=["A review that maps each collected field to a sentence in the policy."],
        evidence=["The field-to-sentence map, with sample values removed."],
        references=[
            "The collection inventory is an input to compliance.subprocessor-disclosure and compliance.transfer-disclosure.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.ai-processing-disclosure",
        family="compliance",
        summary="The privacy policy says when user data is sent to an AI or LLM processor.",
        applies_when="Apps that send user content, prompts, or files to a model provider.",
        application_types=["web", "frontend", "api", "agent", "rag"],
        categories=["compliance"],
        mandatory=[
            "Detect a call that sends user content to a model API or an embedding API.",
            "The privacy policy states that this processing happens, what content is sent, and for what purpose.",
            "Do not send the content until that disclosure is in the shipped policy. A model call hidden from the policy fails the review.",
            "Log the processor name in the review note, not the user's prompt.",
            "When the app integrates an LLM or AI SDK or API, the privacy policy and disclosures explicitly state AI usage and processing, including what content is sent and whether it is used for training.",
        ],
        recommended=[
            "Name the purpose narrowly (answer the question, moderate, embed) rather than 'improve the service' with no bound.",
            "Related: UK GDPR, GDPR, and ICO guidance treat a model provider as a processor that the notice should name. CCPA and CPRA notices should say when personal information is disclosed for AI processing. Pair with compliance.no-training-on-user-uploads. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "Prompts sent to a provider while the policy never mentions automated processing.",
            "An OpenAI, Anthropic, or other model SDK in the app while the privacy policy never says the product uses AI.",
        ],
        verification=[
            "A review that the policy paragraph and the model client exist together, or that the client was removed."
        ],
        evidence=["The policy paragraph reference and the call site that was reviewed."],
        references=[
            "Pair this with compliance.ai-interaction-disclosure, which tells the person they are interacting with a model.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.subprocessor-disclosure",
        family="compliance",
        summary="The privacy policy names the processors that receive personal data.",
        applies_when="Apps that send personal data to analytics, an LLM API, payments, email, storage, or auth.",
        application_types=["web", "frontend", "api", "agent"],
        categories=["compliance"],
        mandatory=[
            "Inventory third parties that receive personal data: analytics, model APIs, payment, email, hosting, and support tools.",
            "Name each processor in the privacy policy or in a linked subprocessor list.",
            "Do not add a new processor in code until the list names it. Remove a processor that the product no longer uses.",
            "Record the inventory in review. Do not include API keys or customer payloads.",
            "Inventory analytics, AI providers, payments, email, storage, and auth used in code, and name each one in the privacy policy or subprocessor list.",
            "Inventory every third-party script, pixel, analytics SDK, and other SDK. Record what personal data each one receives and whether it waits for consent before it loads.",
            "A pixel or SDK that loads or shares personal data without that inventory and consent gate fails the pre launch check.",
        ],
        recommended=[
            "Note the country or region of each processor next to the name when the product makes a transfer disclosure.",
            "Open the network panel, list every domain that receives personal data, and match that list to the policy. Include error tracking and advertising pixels.",
            "Related: UK GDPR and GDPR processor disclosure, ICO guidance, and CCPA or CPRA service-provider lists. Pair with compliance.cookie-consent for the consent gate and security.third-party-script-integrity for script integrity. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "An analytics or model SDK added with no change to the processor list.",
            "A tracking pixel, payment SDK, or auth provider that the privacy policy never names.",
            "A third-party script, pixel, or SDK that loads on first paint with no inventory and no consent gate.",
        ],
        verification=[
            "A review that every outbound personal-data client has a matching processor name."
        ],
        evidence=["The inventory and the policy list, with credentials removed."],
        references=[
            "Works with compliance.transfer-disclosure when a processor is outside the user's region.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.promised-deletion",
        family="compliance",
        summary="When the product says an upload or an account will be deleted, storage and backups actually drop it.",
        applies_when="Apps that promise deletion of uploads, accounts, or content.",
        application_types=["web", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Detect a delete control, a retention setting, or copy that tells the user the data is deleted.",
            "Delete or tombstone the object in the primary store, the derived copies, and object storage. Apply the same rule to backups on a documented cycle the user can read.",
            "A delete request that only hides the row in the UI fails the check. Do not keep the object in a public or private bucket after the promised time.",
            "Log the object id, the stores that were updated, and the outcome. Do not log the object body. Alert when a delete job leaves objects behind.",
            "When a user deletes a message or other content, the API stops returning its body. Do not return a deleted record with its text still in the response, even when a deleted flag is set.",
            "When the product promises that an upload or an account will be deleted, purge the object from cloud or object storage such as S3, R2, Supabase, GCS, or Blob. Soft-deleting the database row is not enough.",
        ],
        recommended=[
            "Make deletion idempotent so a retry finishes the stores the first attempt missed.",
            "Related: UK GDPR, GDPR, and ICO erasure duties, and CCPA or CPRA deletion requests, need the stored object gone, not only hidden. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A delete button that sets a hidden flag and leaves the file in the bucket.",
            "A backup that restores deleted personal data with no further deletion step.",
            "A message shows as deleted in the app, but its API response still contains the text with deleted set to true.",
            "A promised delete that only soft-deletes the database row and leaves the file in S3, R2, Supabase, GCS, or Blob.",
        ],
        verification=[
            "A test that after delete the primary row and the object key are gone, and a note of how backups are covered."
        ],
        evidence=["The test, the list of stores, and the backup cycle note."],
        references=[
            "Distinct from compliance.data-subject-requests, which covers an access, export, and erasure request workflow.",
            "security.sensitive-data requires a retention note for confidential data and does not by itself prove a promised upload delete.",
            "Strengthened with the deleted content rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.authentic-testimonials",
        family="compliance",
        summary="A testimonial, rating, or review on the site is a real one the product can point at.",
        applies_when="Marketing pages that show testimonials, stars, reviews, or customer logos.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect a quote, a star rating, or a review count that the product did not load from a review record.",
            "Render a testimonial only from a record the team can trace to a person or a verified source. Fabricated quotes and invented counts are a failed check.",
            "Remove the component or replace it with a real record before release. Do not leave placeholder praise in production.",
            "Record which records were checked. Do not publish the person's private contact details in the engineering note.",
            "Flag placeholder, fabricated, or AI-generated testimonials, reviews, logos, and star ratings in marketing pages and landing copy before shipping.",
            "Do not ship fake trust badges, invented customer counts, or synthetic social proof. A badge, count, or activity ticker the product cannot verify fails the check.",
        ],
        recommended=[
            "Label a demonstrative example as an example so it cannot be read as a customer quote.",
            "If a quote is from the team, a founder, or an employee, label that connection. Do not hide negative reviews while claiming the widget shows real feedback.",
            "Related: the FTC consumer reviews rule and endorsement guides, and the UK DMCC Act unfair commercial practices rules, treat fake or undisclosed reviews as a shipping risk. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "Hard-coded five-star quotes written by the team and presented as customers.",
            "A review count that is a constant in the frontend.",
            "Placeholder, fabricated, or AI-generated testimonials, logos, or star ratings left on a landing page.",
            "A trust badge, customer count, or live activity ticker that the product cannot verify.",
        ],
        verification=[
            "A review that each testimonial on the page has a source record, or that the block was removed."
        ],
        evidence=["The source id for each quote, or the diff that removed the block."],
        references=[
            "This is a content-integrity check for the page the agent ships, not a legal opinion.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.cancel-parity",
        family="compliance",
        summary="Cancelling a subscription takes no more steps than starting it, and the path is not disguised.",
        applies_when="Apps that let a person start a paid subscription.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "Count the steps to start a paid plan and the steps to cancel it.",
            "The cancel path is available in the product, without a required phone call or a chat that the signup did not require, and it uses the same or fewer steps.",
            "Do not add confirmshaming, a hidden button, or an extra obstacle that signup did not have. A failed parity check blocks the billing UI change.",
            "Log the step counts in the review. Alert the reviewer when cancel is longer than signup.",
            "For a subscription or billing app, provide a clear self-serve cancellation flow with click-to-cancel parity. Do not require more clicks than signup, and do not trap cancellation behind support only.",
        ],
        recommended=[
            "Send a confirmation that states when access ends.",
            "Related: the FTC negative-option and ROSCA rules, and the UK DMCC Act subscription rules, expect cancellation to be as easy as signup. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "Signup in one click and cancellation only through an email the user must compose.",
            "A cancel button behind a guilt modal that has no equally direct confirm.",
            "Cancellation that requires a phone call, a chat, or more clicks than signing up.",
        ],
        verification=[
            "A walkthrough note that lists the signup steps and the cancel steps side by side."
        ],
        evidence=["The two step lists and the route or handler for cancel."],
        references=[
            "Pair with compliance.unticked-consent for pre-ticked boxes and confirmshaming on consent, which is a different screen.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.trial-renewal-notice",
        family="compliance",
        summary="A free trial that will charge the person discloses that fact and reminds them before the charge.",
        applies_when="Apps that start a free trial which converts to a paid charge.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "Detect a trial that stores a payment method and later charges it.",
            "Show the price, the interval, and the date of the first charge before the person starts the trial. State that it renews until they cancel.",
            "Send or display a reminder before the first charge. Do not charge a trial that was presented as free with no renewal term.",
            "Log the trial id and whether the disclosure and the reminder were scheduled. Do not log the full card number.",
            "For a free trial that converts to a paid subscription, implement a pre-charge trial-ending reminder and a clear billing disclosure of the price, the interval, and the first charge date before the card is taken.",
        ],
        recommended=[
            "Let the person cancel from the reminder without starting a new support thread.",
            "Show the price, the cadence, the renewal date, and the cancel path on the same screen as the card field.",
            "Related: FTC negative-option rules, US state auto-renewal reminder laws, and the UK DMCC Act. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A trial button that does not mention the later charge.",
            "A charge with no reminder and no record of the terms that were shown.",
            "A free trial that auto-charges with no reminder and no billing disclosure.",
        ],
        verification=[
            "A test or review that starting a trial requires the renewal terms, and that a reminder is scheduled before the charge date."
        ],
        evidence=[
            "The disclosure text location, the reminder schedule, and the test or review note."
        ],
        references=[
            "Works with compliance.price-transparency, which covers the price shown at checkout.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.crisis-signposting",
        family="compliance",
        summary="A chatbot that can meet a self-harm or crisis message has a safe response and a path to human help.",
        applies_when="Chat, agent, and web apps that talk with a person through a model.",
        application_types=["chat", "agent", "web", "api", "rag"],
        categories=["compliance"],
        mandatory=[
            "Detect a conversational model the end user can message.",
            "On a self-harm or crisis message, stop ordinary advice. Show a short supportive response and signpost a crisis resource the product maintains for that audience.",
            "Do not continue a role-play, a diagnosis, or a method. Do not claim the bot is a clinician. Cap the automated reply to the safe response.",
            "Log that the safe-response path ran, with the content redacted. Alert when the path is missing from a build that ships a chatbot.",
            "For a user-facing AI chat or conversational assistant, detect crisis or self-harm messages and return a safe helpline or escalation response.",
        ],
        recommended=[
            "Have a human review the resource list for the regions the product serves, and keep it in configuration rather than inside the model.",
            "Related: pair with compliance.ai-interaction-disclosure so the person is told they are talking to a model. Companion-chatbot rules in some US states expect a crisis protocol. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A general assistant with no crisis branch.",
            "A reply that gives instructions for self-harm because the model continued the conversation.",
            "A user-facing AI chatbot with no self-harm response and no helpline or escalation path.",
        ],
        verification=[
            "A fixture crisis message returns the safe response and the configured resource, and does not return method content."
        ],
        evidence=[
            "The fixture result with the user text redacted, and the configuration entry for the resource."
        ],
        references=[
            "This is a product-safety check for a bot the agent ships. It does not replace local emergency services.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.cookie-consent",
        family="compliance",
        summary="Non-essential trackers wait until the person has made a consent choice.",
        applies_when="Web and frontend apps that load analytics, advertising, or other non-essential trackers.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Classify each cookie and tracker as essential or not.",
            "Do not set a non-essential cookie or load its script before a recorded consent choice. Essential cookies may load without that choice.",
            "Offer a reject path that is as available as accept. A pre-ticked non-essential box is a failed check.",
            "Require a real opt-in choice before non-essential trackers load. Implied consent, continued browsing, or a pre-selected accept is a failed check.",
            "Reject is as easy as accept: same prominence, same number of clicks, and no extra screen.",
            "Log the consent choice id and the tracker category, not a device fingerprint beyond what the choice itself needs. Alert when a non-essential script is present on first paint.",
        ],
        recommended=[
            "Remember the choice and do not ask again on every request once it is stored.",
            "Related: compliance.cookie-policy-present covers the cookie policy document that names each cookie and tracker.",
        ],
        anti_patterns=[
            "Analytics loaded in the document head before the banner.",
            "Reject hidden behind another screen while accept is one click.",
            "A banner that treats continued browsing as consent, or that pre-selects accept.",
        ],
        verification=[
            "A test that the first document load contains no non-essential tracker, and that consent then allows it."
        ],
        evidence=["The test and the tracker classification."],
        references=[
            "UK and EU PECR and GDPR are the usual reason a product needs this control. The check is the engineering behavior, not a legal conclusion."
        ],
    ),
    Policy(
        id="compliance.data-subject-requests",
        family="compliance",
        summary="A person can ask for a copy of their data and for erasure, and the app has a path that finishes the request.",
        applies_when="Apps that store personal data about an account holder.",
        application_types=["web", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Provide a request path for access, export, and erasure that an authenticated person can find.",
            "Export the data the product holds for that person in a documented format. Erasure follows compliance.promised-deletion for the stores in scope.",
            "Authenticate the requester. Do not export one person's data to another. Close the request with a status the person can see.",
            "Provide a self-service account and data deletion flow in the product, plus a GDPR or CCPA erasure request path. A privacy policy email with no in-product delete control fails the check.",
            "Log the request id, the type, and the status. Do not log the exported body. Alert when a request sits past the product's stated window.",
        ],
        recommended=[
            "Make the export a file the person downloads, with the same access check as the account.",
            "Related: compliance.promised-deletion covers the stores that must actually drop the data after erasure.",
        ],
        anti_patterns=[
            "An email address on the privacy policy with no owner and no status.",
            "An export route that takes a user id from the query string and skips authentication.",
            "A settings page with no self-service delete account or delete data control.",
        ],
        verification=[
            "A test that the account holder receives their export and a different account does not, and that erasure changes the request status."
        ],
        evidence=["The test and the request-status record, with the export body omitted."],
        references=[
            "Distinct from a marketing delete promise. This is the access, export, and erasure workflow."
        ],
    ),
    Policy(
        id="compliance.childrens-data",
        family="compliance",
        summary="A product that children can use has an age gate and does not collect a child's data without the required check.",
        applies_when="Apps directed at children or that knowingly collect data from a child.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "Decide whether the product is directed at children or is a general audience that still asks age.",
            "Gate the account or the collection on an age check the product has defined. Do not collect more than the product needs before that check.",
            "Ask for age on the signup form, or use another age check the product has defined, before an account is created, so a child is not signed up without the check.",
            "When the check says the person is under the product's child threshold, stop the adult collection path and do not load non-essential trackers or model training use.",
            "When a minor may use the app, collect verifiable parental consent before the child's account or data collection continues. An age gate with no parental consent path for a user under the threshold fails the check.",
            "Log the gate result as above or below the threshold, not the date of birth. Alert when the collection path runs with no age gate in a child-directed build.",
        ],
        recommended=[
            "Keep the threshold and the blocked fields in configuration the review can read.",
            "Related: COPPA, GDPR-K, and the UK Children's Code (Age Appropriate Design Code) are common reasons for this control. Pair with compliance.kids-data-in-ai when a child can reach a model.",
        ],
        anti_patterns=[
            "A child-directed app with the same trackers and the same profile form as an adult product.",
            "Asking for a date of birth and then ignoring it.",
            "A user under the child threshold who continues into the adult collection path with no parental consent check.",
        ],
        verification=[
            "A test account under the threshold does not enter the adult collection or tracker path."
        ],
        evidence=["The threshold configuration and the test."],
        references=[
            "COPPA and the UK Age Appropriate Design Code are common reasons for this control.",
            "The check is the age gate and the reduced collection, not a filing or a fine.",
            "Strengthened with the signup age check from: Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.ai-interaction-disclosure",
        family="compliance",
        summary="A person is told when they are talking to a model, and synthetic content is labeled when the product presents it as media.",
        applies_when="Chatbots and features that show AI-generated text, image, or audio to a person.",
        application_types=["web", "frontend", "chat", "agent"],
        categories=["compliance"],
        mandatory=[
            "Detect a chat surface or a generated media surface.",
            "Tell the person, in the interface, that they are interacting with an AI system. Label generated media as generated when it could be taken as a recording of a real person or event.",
            "Do not remove the disclosure to make the bot feel human. A build without the disclosure fails the review.",
            "Record the screen where the disclosure renders. Do not record the conversation.",
        ],
        recommended=[
            "Keep the disclosure visible at the start of the conversation, not only in a terms page."
        ],
        anti_patterns=[
            "A bot presented as a named human employee.",
            "A generated voice or face with no label.",
        ],
        verification=[
            "A review or a test that the chat surface contains the disclosure before the first reply."
        ],
        evidence=["The screen or the test assertion, without a transcript."],
        references=[
            "EU AI Act transparency duties are a common reason for this control. The check is the disclosure in the UI.",
            "Distinct from compliance.ai-processing-disclosure, which is the privacy-policy statement that data is sent to a model.",
        ],
    ),
    Policy(
        id="compliance.checkout-terms",
        family="compliance",
        summary="Signup and checkout show the terms of service, and checkout also shows the refund policy, before the person continues.",
        applies_when="Web and frontend apps that create an account or take a payment.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Link the terms of service and the refund policy from the checkout screen, and make both documents resolve.",
            "The person can open them before confirming payment. A missing refund policy on a paid product fails the check.",
            "Do not confirm payment on a screen that has neither link.",
            "Link the terms of service from signup as well as checkout. Both documents are reachable and written so a person can read them.",
            "The refund policy states refund, cancellation, and cooling-off terms before purchase. A paid product with no cooling-off or cancellation terms in that document fails the check.",
            "Record the URLs in the review.",
        ],
        recommended=[
            "Keep the refund conditions in the refund document, not only in a chat reply.",
            "Related: this is an engineering check, not a legal conclusion. Cooling-off and cancellation rules depend on the markets the product serves.",
        ],
        anti_patterns=[
            "A pay button with no terms link and no refund link.",
            "A refund link to an empty page.",
            "Signup with no terms of service link.",
            "A refund page that does not say how to cancel or whether a cooling-off period applies.",
        ],
        verification=[
            "A review that both links on checkout return a document with the product's terms, and that signup links the terms of service."
        ],
        evidence=["The terms and refund URLs and the review result."],
        references=[
            "Pair with compliance.price-transparency so the price and the terms are on the same step."
        ],
    ),
    Policy(
        id="compliance.unticked-consent",
        family="compliance",
        summary="Optional consent starts unticked, and the decline path does not shame the person.",
        applies_when="Forms that ask for marketing, terms, data use, sharing, or other consent.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect a checkbox or a toggle for an optional consent.",
            "Render it unticked. The accept and decline actions use neutral labels.",
            "A pre-ticked box or a decline label that insults or pressures the person fails the review. Do not submit the optional consent by default.",
            "Marketing, terms, and data-use checkboxes start unchecked. Never pre-check them. A terms or data-use box that is checked in the HTML or default state fails the review.",
            "Record the control and its default in the review.",
        ],
        recommended=[
            "Store the choice the person made, including a decline, so a later screen does not flip it.",
            "Related: compliance.no-dark-patterns covers trick opt-outs and hidden toggles beyond the consent checkbox.",
        ],
        anti_patterns=[
            "A newsletter box that is checked in the HTML.",
            "A decline button labeled as a personal failing.",
            "A terms or data-use checkbox that is pre-checked on first render.",
        ],
        verification=[
            "A test that the optional checkbox is not selected on first render and that submit without a click does not record consent."
        ],
        evidence=["The test and the default value in the component."],
        references=[
            "Distinct from compliance.cancel-parity, which compares signup steps with cancel steps."
        ],
    ),
    Policy(
        id="compliance.marketing-unsubscribe",
        family="compliance",
        summary="A marketing email has a working unsubscribe, and marketing mail is not sent without the consent the product requires.",
        applies_when="Apps that send marketing email.",
        application_types=["web", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Separate marketing mail from a transactional message about an account or an order.",
            "Send marketing mail only when the consent record says so. Include an unsubscribe control that the person can complete without signing in again.",
            "Honor an unsubscribe before the next marketing send. Do not hide the control in an image with no text alternative.",
            "Include a working unsubscribe control and a real postal address of the sender in every marketing or launch email, including updates sent to a waitlist.",
            "Every marketing or promotional email includes a working one-click unsubscribe and a path to preference management. An unsubscribe that requires login, or that only reduces frequency, fails the check.",
            "Log the message class, the consent state, and the unsubscribe event. Do not log the message body. Alert when a marketing send has no unsubscribe header or link.",
        ],
        recommended=[
            "Process an unsubscribe as an idempotent write so a second click still ends the mail.",
            "Related: CAN-SPAM, PECR, and one-click unsubscribe headers are common reasons for this control. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A marketing blast to every account.",
            "An unsubscribe link that 404s or that only reduces frequency with no stop.",
            "A promotional email whose unsubscribe requires signing in, or that has no preference management path.",
        ],
        verification=[
            "A test that a recipient without consent is not mailed, and that unsubscribe stops the next send."
        ],
        evidence=["The test and a sample header or link check, with addresses removed."],
        references=[
            "CAN-SPAM and PECR are common reasons for this control. The check is consent plus a working unsubscribe.",
            "Strengthened with the unsubscribe and real address rule from: Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.price-transparency",
        family="compliance",
        summary="The price the person pays, including mandatory fees, is shown before the last checkout step.",
        applies_when="Apps that display a price and then charge it.",
        application_types=["web", "frontend", "api"],
        categories=["compliance"],
        mandatory=[
            "Detect a price on a product or plan page and the amount sent to the payment call.",
            "Show mandatory fees and the recurring amount before the confirmation step. The payment amount matches the amount that was shown.",
            "For a subscription, say clearly that it renews and how often, such as renews every month, right next to the buy or subscribe button.",
            "Show the upfront total, including taxes, mandatory fees, and the renewal rate, before checkout. Hidden taxes or a renewal rate that appears only after pay fails the check.",
            "A fee that appears for the first time on the final button fails the check. Do not advertise a price the charge will exceed.",
            "Record the shown total and the charged total in the review or the test. Do not record the full card number.",
        ],
        recommended=[
            "Name a tax that depends on location as a tax, and still show it before pay when the location is known.",
            "Related: this is an engineering check for transparent pricing, not a legal conclusion.",
        ],
        anti_patterns=[
            "A headline price that omits a mandatory fee revealed only at payment.",
            "A checkout amount that does not match the plan the person selected.",
            "Taxes or a renewal rate that appear for the first time after the person pays.",
        ],
        verification=[
            "A test that the payment request amount equals the total shown on the previous screen, fees included."
        ],
        evidence=["The test with the two amounts and no card data."],
        references=[
            "Works with compliance.trial-renewal-notice when the first charge is a trial conversion.",
            "Strengthened with the renewal next to the buy button rule from: Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.transfer-disclosure",
        family="compliance",
        summary="The privacy policy says when personal data is transferred to another country or region.",
        applies_when="Apps that store or process personal data in a region other than the person's, or through a processor located there.",
        application_types=["web", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Inventory where the primary store, backups, and named processors keep personal data.",
            "The privacy policy states the regions or the international transfer in language a person can find.",
            "Do not add a store or a processor in a new region until the disclosure mentions that transfer.",
            "Record the region inventory in review. Do not copy personal records into the note.",
        ],
        recommended=[
            "Keep the region next to each processor in the same list compliance.subprocessor-disclosure already requires."
        ],
        anti_patterns=[
            "A database or model region chosen in the console with no change to the privacy policy."
        ],
        verification=[
            "A review that the deployment region and the processor regions appear in the disclosure."
        ],
        evidence=["The region inventory and the policy paragraph that was checked."],
        references=[
            "This is a disclosure check. It does not choose a transfer mechanism or state a penalty."
        ],
    ),
    Policy(
        id="compliance.face-recognition-consent",
        family="compliance",
        summary="A feature that identifies or verifies a person from their face asks for explicit consent first, offers a non biometric alternative, and limits how long face data is kept. Warning if not followed for production apps.",
        applies_when="Apps that run face recognition, face matching, or face based identity checks.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: a face recognition feature without consent, an alternative, and a retention limit fails the production readiness review.",
            "Detect any library, API, or model that matches a face to an identity or compares faces.",
            "Ask for explicit, separate consent before capturing or processing a face, and say what it is used for and how long it is kept.",
            "Offer a way to use the product without face recognition.",
            "Store face templates encrypted, delete them on request, and do not send them to a model provider unless the privacy policy names that processor.",
        ],
        recommended=["Keep a record of consent with the time and the policy version shown."],
        anti_patterns=["A face check switched on by default at signup with no alternative."],
        verification=[
            "A review that the consent screen appears before any face capture, and a test that declining still allows the alternative path."
        ],
        evidence=["The consent screen, the retention setting, and the test."],
        references=[
            "UK GDPR biometric data is special category data. This is an engineering check, not a legal conclusion."
        ],
    ),
    Policy(
        id="compliance.voice-ai-recording-notice",
        family="compliance",
        summary="A voice AI feature tells the person before it records or transcribes them, and says how recordings are stored and deleted. Warning if not followed for production apps.",
        applies_when="Apps with voice assistants, call bots, voice notes, or speech to text.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: recording or transcribing a voice without a clear notice before capture fails the production readiness review.",
            "Show or play a notice before recording starts, including when a call begins.",
            "Make recording visible while it is on, and let the person stop it.",
            "State in the privacy policy whether audio or transcripts are stored, for how long, and which processors receive them.",
            "Delete audio and transcripts on request and on the stated retention schedule.",
        ],
        recommended=["Prefer keeping transcripts only when audio is not needed."],
        anti_patterns=["A voice bot that starts recording on page load with no notice."],
        verification=["A review that the notice is shown or played before the first recording."],
        evidence=["The notice text and where it appears, and the retention setting."],
        references=[
            "Pairs with compliance.ai-interaction-disclosure, which covers telling a person they are talking to a model."
        ],
    ),
    Policy(
        id="compliance.face-scan-notice",
        family="compliance",
        summary="A face scan for liveness, filters, or measurement tells the person what is scanned, why, and whether the image leaves the device. Warning if not followed for production apps.",
        applies_when="Apps that scan a face for liveness checks, filters, measurements, or profile photos.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: a face scan with no explanation of purpose and storage fails the production readiness review.",
            "Explain before the scan what is captured, why, and whether it is processed on the device or sent to a server.",
            "Do not reuse a face scan image for another purpose, such as training, without separate consent.",
            "Delete scan images that are not needed after the check completes.",
        ],
        recommended=["Process the scan on the device when the feature allows it."],
        anti_patterns=[
            "A liveness scan that uploads the image with no notice and keeps it indefinitely."
        ],
        verification=[
            "A review of the pre scan notice and of where the image is processed and stored."
        ],
        evidence=["The notice and the data flow for the scan."],
        references=[
            "Distinct from compliance.face-recognition-consent, which covers matching a face to an identity."
        ],
    ),
    Policy(
        id="compliance.kids-data-in-ai",
        family="compliance",
        summary="A child's data is not sent to an AI model, used for profiling, or kept longer than needed unless the required parental check and disclosure exist. Warning if not followed for production apps.",
        applies_when="Apps children can use that send prompts, files, or profiles to an AI model.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: sending a child's data to an AI model without the required check and disclosure fails the production readiness review.",
            "Detect whether users under the child threshold can reach an AI feature.",
            "Do not send a child's content to a model, and do not build a profile of a child, unless the product has the required parental consent and says so in its privacy policy.",
            "Turn off model training on a child's data.",
        ],
        recommended=[
            "Use the age gate result from compliance.childrens-data to choose the AI path."
        ],
        anti_patterns=["A children's chat feature that logs prompts for model improvement."],
        verification=[
            "A test account under the threshold does not send data to a model training or profiling path."
        ],
        evidence=["The age gate configuration and the test."],
        references=["Builds on compliance.childrens-data for the age gate itself."],
    ),
    Policy(
        id="compliance.kids-voice-retention",
        family="compliance",
        summary="An AI product does not keep a child's voice recordings unless it has the required consent and a short, stated retention period. Warning if not followed for production apps.",
        applies_when="Voice AI features that children can use.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: keeping a child's voice recordings without consent and a stated retention period fails the production readiness review.",
            "Detect whether a voice feature is reachable by users under the child threshold.",
            "Discard a child's audio after processing unless parental consent and a stated purpose allow keeping it.",
            "Do not use a child's voice to train or improve a model, or to build a voice profile.",
            "Let a parent request deletion and confirm the deletion covers storage and backups.",
        ],
        recommended=["Process voice on the device where possible."],
        anti_patterns=["Storing every child's voice clip in a bucket for later analysis."],
        verification=[
            "A test that a child's audio is deleted after processing when no consent to keep it exists."
        ],
        evidence=["The retention setting and the deletion test."],
        references=[
            "Pairs with compliance.voice-ai-recording-notice and compliance.promised-deletion."
        ],
    ),
    Policy(
        id="compliance.no-ai-lawyer-claim",
        family="compliance",
        summary="An AI feature does not claim to be a lawyer or to give legal advice, and points to a qualified professional where legal questions arise. Warning if not followed for production apps.",
        applies_when="AI assistants, chatbots, and generated content that touch legal topics.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: an AI that presents itself as a lawyer or says its output is legal advice fails the production readiness review.",
            "Review system prompts, UI copy, and marketing for claims such as AI lawyer or legal advice.",
            "Label legal information as general information, not advice, and suggest a qualified professional for the person's situation.",
            "Do not let the assistant say it is a licensed lawyer or solicitor.",
        ],
        recommended=["Add a short disclaimer near legal answers in the interface."],
        anti_patterns=[
            "A chatbot named AI Lawyer that tells users its answer replaces a solicitor."
        ],
        verification=["A review of prompts and copy showing no lawyer or legal advice claim."],
        evidence=["The prompt and copy excerpts checked."],
        references=["Pairs with compliance.ai-interaction-disclosure."],
    ),
    Policy(
        id="compliance.no-false-specialist-claim",
        family="compliance",
        summary="An AI feature does not claim to be a doctor, therapist, financial adviser, or other specialist when it is not qualified. Warning if not followed for production apps.",
        applies_when="AI assistants and generated content that touch health, mental health, finance, tax, or other specialist topics.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: an AI that claims to be a qualified specialist it is not fails the production readiness review.",
            "Review prompts, names, avatars, and copy for specialist claims such as doctor, therapist, or adviser.",
            "Describe the assistant as an AI tool and say its output is not professional advice.",
            "Signpost qualified help for urgent or serious cases.",
        ],
        recommended=["Keep assistant names neutral rather than professional titles."],
        anti_patterns=["An assistant introduced as your personal doctor."],
        verification=["A review of prompts and copy showing no false specialist claim."],
        evidence=["The prompt and copy excerpts checked."],
        references=["Pairs with compliance.crisis-signposting for urgent situations."],
    ),
    Policy(
        id="compliance.no-training-on-user-uploads",
        family="compliance",
        summary="User uploads are not used to train or improve AI models unless the user has been told and has agreed. Warning if not followed for production apps.",
        applies_when="Apps that accept uploads and use AI models.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: training on user uploads without telling the user and getting agreement fails the production readiness review.",
            "Detect any pipeline that copies uploads into a training, fine tuning, or evaluation dataset.",
            "Default to not training on user uploads. If training is offered, make it opt in and separate from the main service.",
            "State in the privacy policy whether uploads are used for training and which provider's settings apply.",
            "Let a user withdraw, and stop future training use of their uploads.",
        ],
        recommended=["Check the model provider's data use settings and record them."],
        anti_patterns=["A default setting that adds every upload to a training set."],
        verification=["A review of the training pipeline and the privacy policy statement."],
        evidence=["The pipeline setting and the policy paragraph."],
        references=["Pairs with compliance.ai-processing-disclosure."],
    ),
    Policy(
        id="compliance.no-counterfeit-or-face-scraping",
        family="compliance",
        summary="A product does not generate or help make counterfeit money, and does not scrape faces from the web or from users without consent. Requested as fake cash and scraping faces. Warning if not followed for production apps.",
        applies_when="Image generation features, data collection pipelines, and face datasets.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Warning if not followed for production apps: a feature that produces counterfeit currency, or that scrapes faces without consent, fails the production readiness review.",
            "Block prompts and outputs that ask for realistic copies of banknotes or coins.",
            "Do not collect face images by scraping websites, social media, or user content without a lawful basis and consent.",
            "Check third party face datasets for their source and licence before use.",
        ],
        recommended=["Log blocked requests by category, not by content."],
        anti_patterns=[
            "An image tool with no filter on currency prompts.",
            "A face dataset built by scraping profile photos.",
        ],
        verification=[
            "A test that a currency generation request is refused, and a record of the source of any face dataset."
        ],
        evidence=["The refusal test and the dataset source record."],
        references=["This is an engineering check, not a legal conclusion."],
    ),
    Policy(
        id="compliance.text-message-consent",
        family="compliance",
        summary="Text messages, including launch and waitlist announcements, are sent only to people who gave written consent for texts first, and that consent is recorded. This is an engineering check, not a legal conclusion.",
        applies_when="Apps that send SMS or other text messages to users, waitlists, or marketing lists.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Get written consent for text messages before the first text is sent. Do not treat signing up for a waitlist or giving an email address as consent to receive texts.",
            "Store the consent record: who agreed, the phone number, when, and the wording shown.",
            "Before a bulk or launch send, filter the list to numbers with a stored consent record, and skip every other number.",
        ],
        recommended=[
            "Secure coding pattern: a consent column set only when the person gives written consent, and a send job that selects recipients with consent = true.",
            "Related: compliance.marketing-unsubscribe covers marketing email, and security.sms-pumping covers SMS cost abuse.",
        ],
        anti_patterns=[
            "Texting a waitlist about a launch when people only gave an email address or a phone number without agreeing to texts.",
            "A phone field on a signup form that opts the person into texts by default.",
        ],
        verification=[
            "A test that a number without a stored written consent record is not sent a text."
        ],
        evidence=["The consent control, the stored consent fields, and the recipient filter test."],
        references=[
            "Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. The reel's closing checklist: spend caps and rate limits, keyboard and alt text, row level security on every table, consent before texting, and no self triggering functions. Figures and claims in the reel are the creator's and are not verified here.",
            "Related rules depend on the country. Check the rules that apply to the product's users.",
        ],
    ),
    Policy(
        id="compliance.self-hosted-fonts",
        family="compliance",
        summary="Web fonts are hosted by the app itself, not loaded from Google Fonts or another third party font host, so a visitor's IP address is not sent to that third party on page load. This is an engineering check, not a legal conclusion.",
        applies_when="Web and frontend apps that use web fonts.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Search the code, the stylesheets, and the built HTML for fonts.googleapis.com, fonts.gstatic.com, and other third party font hosts.",
            "Download the font files the licence allows and serve them from the app's own domain or bundle, for example with @font-face and local files or the framework's font loader.",
            "Remove the third party font links and preconnect hints once the fonts are self hosted.",
            "Keep the font licence file with the self hosted fonts.",
        ],
        recommended=[
            "Secure coding pattern: use next/font/local in Next.js, or download the woff2 files into public/fonts and declare them with @font-face and font-display: swap.",
            "Check the browser network panel on each page and confirm no request goes to a third party font host.",
            "Related: security.third-party-script-integrity covers third party scripts loaded at run time.",
        ],
        anti_patterns=[
            "A link or @import that loads a stylesheet from fonts.googleapis.com.",
            "A preconnect hint to fonts.gstatic.com left in the page after the fonts were self hosted.",
        ],
        verification=[
            "A search of the source and built output finds no third party font host, and the network panel shows fonts loaded from the app's own domain."
        ],
        evidence=["The font host search output and the list of self hosted font files."],
        references=[
            "Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.session-recording-input-masking",
        family="compliance",
        summary="Analytics or session recording tools do not record what people type, and any recording is disclosed, so typed personal data and passwords are not captured. This is an engineering check, not a legal conclusion.",
        applies_when="Web and frontend apps that use analytics, session replay, or screen recording tools.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "List every analytics, session replay, and heat map tool in the app and whether it can record input, keystrokes, or the screen.",
            "Mask or block all form inputs in session recording by default, and never record password, payment, or other sensitive fields.",
            "Turn off session recording unless the product needs it. Where it is used, say so in the privacy notice and follow the consent rules that apply.",
            "Do not send typed field values to analytics events.",
        ],
        recommended=[
            "Secure coding pattern: enable the recorder's mask all inputs option, add its block class to sensitive fields, and check a recorded session shows masked values.",
            "Related: compliance.cookie-consent covers consent for non essential tracking, and compliance.privacy-collection-disclosure covers what the privacy policy discloses.",
        ],
        anti_patterns=[
            "A session replay tool that records every keystroke in plain text.",
            "An analytics event that includes the value a person typed into a form.",
        ],
        verification=[
            "A recorded test session shows typed values masked, and the tool list shows recording off or disclosed."
        ],
        evidence=[
            "The list of recording tools, the masking settings, and a masked session sample."
        ],
        references=[
            "Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.user-upload-copyright-agent",
        family="compliance",
        summary="An app that lets users upload content, such as profile pictures, has a copyright notice and takedown process, including a designated copyright agent where the product serves that market. This is an engineering check, not a legal conclusion.",
        applies_when="Apps where users upload images, video, audio, or other content, including profile pictures.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Detect user upload features, including profile pictures, avatars, and attachments.",
            "Provide a way for a rights holder to report content that infringes copyright, and a way for the team to remove or disable access to reported content.",
            "Where the product serves the US market, record whether a designated copyright agent is registered and publish the agent's contact details, for example on a copyright or DMCA page.",
            "Keep a record of reports and the action taken.",
        ],
        recommended=[
            "Secure coding pattern: a copyright page with the agent contact and a report form, plus an admin action that removes or hides reported content.",
            "Ask the owner before registering anything or paying a registration fee.",
            "Related: security.dangerous-upload-types covers upload file types, and infrastructure.public-object-storage covers public buckets.",
        ],
        anti_patterns=[
            "Profile picture uploads with no way to report a stolen image.",
            "A takedown request that nobody can act on because there is no removal path.",
        ],
        verification=[
            "A review shows the report path, the removal action, and the published agent contact where it applies."
        ],
        evidence=[
            "The copyright page or report path, the removal action, and the agent registration status."
        ],
        references=[
            "Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. The reel lists six pre launch checks: Google Fonts, analytics, signup forms, profile pictures, Stripe checkout, and launch emails. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.refund-revokes-entitlement",
        family="security",
        summary="A refund, cancellation, or revoked purchase takes away the paid access it paid for, including purchases refunded by an app store. Warning if not followed for production apps.",
        applies_when="Apps that sell subscriptions, in app purchases, or paid plans through an app store, Stripe, or another payment provider.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: a user who is refunded and keeps premium access fails the production readiness review.",
            "Handle refund, revocation, and cancellation events from the payment provider or app store through a signed webhook or server notification, and verify them as security.webhook-signatures requires.",
            "When a refund or revocation arrives, remove the paid entitlement on the server and record the event id so a repeated notification does not change it twice.",
            "Check the entitlement with the provider on the server when the access matters, so a missed notification is caught.",
            "Log the purchase id, the event type, and the entitlement change. Do not log payment details.",
        ],
        recommended=[
            "Secure coding pattern: store the provider's entitlement state with an expiry, update it from refund and revocation notifications, and read it on the server before serving a paid feature.",
            "Related: security.client-trusted-pricing keeps paid status on the server, and security.webhook-signatures verifies the provider notification.",
        ],
        anti_patterns=[
            "A refund approved by the app store while the app still shows premium active.",
            "Premium granted once at purchase and never checked again.",
        ],
        verification=[
            "A test that sends a refund or revocation event and confirms the paid feature is refused afterwards."
        ],
        evidence=["The notification handler, the entitlement record, and the refund test."],
        references=[
            "CWE-840 Business Logic Errors",
            "Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.upload-location-metadata",
        family="compliance",
        summary="Photos and files that users upload have location and device metadata removed before anyone else can view or download them, so a photo does not reveal a home address.",
        applies_when="Apps that accept photo or file uploads and show them to other users or the public.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Detect photo and file upload paths and check whether the stored file keeps EXIF or other metadata, including GPS coordinates.",
            "Strip location and device metadata from uploads on the server before they are stored for sharing or served to anyone other than the owner.",
            "Do not return metadata fields such as GPS coordinates in the API response for a shared file.",
            "If the product needs location for its own purpose, ask the user, keep it separate from the shared file, and say so in the privacy notice.",
        ],
        recommended=[
            "Secure coding pattern: re encode the image on the server, which drops EXIF, and check a downloaded copy with a metadata reader shows no GPS fields.",
            "Related: compliance.privacy-collection-disclosure covers naming collected data in the privacy policy.",
        ],
        anti_patterns=[
            "A shared photo whose details show the GPS coordinates of where it was taken.",
            "Relying on the browser or the phone to remove metadata before upload.",
        ],
        verification=[
            "Upload a photo with GPS metadata, download it as another user, and confirm no location metadata remains."
        ],
        evidence=["The upload pipeline step that strips metadata and the metadata check output."],
        references=[
            "CWE-200 Exposure of Sensitive Information to an Unauthorized Actor",
            "Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="compliance.cookie-policy-present",
        family="compliance",
        summary="An app that uses cookies or trackers ships with a cookie policy that names each cookie or tracker and its purpose.",
        applies_when="Web and frontend apps that set cookies or load analytics, advertising, or other trackers.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect cookies, local storage used as a tracker, pixels, and analytics or advertising scripts.",
            "Require a cookie policy document in the product that names each cookie or tracker, whether it is essential, and its purpose.",
            "Link the cookie policy from the cookie banner and from the footer or privacy policy. A missing page, a 404, or placeholder copy fails the pre launch check.",
            "Do not ship a cookie or tracker the policy does not mention. Remove it or update the policy before release.",
            "Log the check as pass or fail with the route that was examined. Do not log cookie values or personal data.",
        ],
        recommended=[
            "Keep the cookie policy URL stable so a person can find the version they were shown.",
            "Related: compliance.cookie-consent covers the opt-in banner. compliance.subprocessor-disclosure covers naming processors. UK and EU PECR and GDPR are common reasons for this control. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "Analytics cookies set with no cookie policy page.",
            "A cookie policy that says the site uses only essential cookies while marketing pixels load.",
            "A cookie banner with no link to a cookie policy.",
        ],
        verification=[
            "A test or a review that the cookie banner and the footer resolve a non-empty cookie policy that names the trackers the app loads."
        ],
        evidence=[
            "The URL that was checked, the tracker list, and the result of the test or review."
        ],
        references=[
            "Distinct from compliance.cookie-consent, which is the consent choice before non-essential trackers load.",
            "This is an engineering check for a pre launch cookie disclosure, not a legal conclusion.",
        ],
    ),
    Policy(
        id="compliance.data-minimization",
        family="compliance",
        summary="Forms, schemas, analytics, and APIs collect only the personal data the product needs for the stated purpose.",
        applies_when="Apps that collect account, contact, device, analytics, or user-content data.",
        application_types=["web", "frontend", "api", "service"],
        categories=["compliance"],
        mandatory=[
            "Inventory the personal data collected in forms, database schemas, analytics events, and API payloads.",
            "Keep only the fields the product needs for the stated purpose. Remove a field that has no current use.",
            "Do not send extra personal data to analytics, logs, or a third party because the form happened to collect it.",
            "A signup, checkout, or profile form that asks for data the product does not use fails the pre launch check.",
            "Record the inventory in review. Do not paste user records into the note.",
        ],
        recommended=[
            "Regenerate the inventory when a new field is added to a form, schema, analytics call, or API.",
            "Related: compliance.privacy-collection-disclosure requires the privacy policy to name what is collected. security.sensitive-data covers retention of confidential data. GDPR data minimization and CCPA or CPRA purpose limits are common reasons for this control. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A signup form that asks for a phone number, date of birth, and address the product never uses.",
            "An analytics event that includes the full profile because the object was easy to serialize.",
            "An API that returns more personal fields than the screen needs.",
        ],
        verification=[
            "A review that maps each collected field to a current product purpose, or that removes the unused field."
        ],
        evidence=["The field-to-purpose map, with sample values removed."],
        references=[
            "Distinct from compliance.privacy-collection-disclosure, which checks that collected categories are named in the privacy policy.",
        ],
    ),
    Policy(
        id="compliance.no-dark-patterns",
        family="compliance",
        summary="The product does not use deceptive cancellation flows, trick opt-outs, confirmshaming, or hidden toggles.",
        applies_when="Web and frontend apps with signup, checkout, consent, marketing, or cancellation screens.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect cancellation, consent, marketing, and preference screens.",
            "Do not hide a cancel, reject, or opt-out control, and do not make it harder to find than the matching accept or continue control.",
            "Do not use confirmshaming, a trick opt-out, a disguised toggle, or a pre-selected choice that the person did not make.",
            "A deceptive cancellation flow, a trick opt-out, confirmshaming, or a hidden toggle fails the pre launch check.",
            "Record the screens that were checked. Do not record personal data from the form.",
        ],
        recommended=[
            "Use the same visual weight and the same number of steps for reject as for accept.",
            "Related: compliance.cancel-parity covers cancel steps versus signup steps. compliance.unticked-consent covers pre-ticked boxes and confirmshaming on consent. compliance.cookie-consent covers reject as easy as accept on the cookie banner. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A cancel control hidden in a menu while subscribe is a primary button.",
            "An opt-out labeled so the person appears to accept by declining.",
            "A preference toggle that looks off while the setting is on.",
            "A guilt modal that has no equally direct confirm.",
        ],
        verification=[
            "A walkthrough of signup, consent, marketing, and cancel screens that lists each accept and decline control side by side."
        ],
        evidence=["The screen list and the control comparison."],
        references=[
            "FTC dark-pattern guidance and the UK DMCC Act unfair commercial practices rules are common reasons for this control.",
        ],
    ),
    Policy(
        id="compliance.substantiated-claims",
        family="compliance",
        summary="Marketing, performance, financial, legal, or health claims on the product are substantiated before they ship.",
        applies_when="Marketing pages, landing copy, ads, and in-product claims about results, money, legal outcomes, or health.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect marketing, performance, financial, legal, or health claims in landing copy, ads, and in-product text.",
            "Ship a claim only when the team can point at a record, a measurement, or a source that supports it.",
            "Remove or rewrite an unsupported claim before release. Do not leave placeholder results, invented savings, or unproven health or legal outcomes in production.",
            "Record which claims were checked and the source used. Do not invent a study or a customer result.",
        ],
        recommended=[
            "Label a projection or an example as an example so it cannot be read as a guaranteed result.",
            "Related: compliance.authentic-testimonials covers fake reviews. compliance.no-ai-lawyer-claim and compliance.no-false-specialist-claim cover an AI that claims to be a lawyer or a specialist. FTC advertising substantiation and the UK DMCC Act are common reasons for this control. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A landing page that promises a percentage improvement with no measurement behind it.",
            "A financial claim of guaranteed returns or savings the product cannot show.",
            "A health or legal outcome stated as fact with no source.",
        ],
        verification=[
            "A review that each marketing, performance, financial, legal, or health claim has a source, or that the claim was removed."
        ],
        evidence=[
            "The claim list and the source for each kept claim, or the diff that removed it."
        ],
        references=[
            "This is a content-integrity check for the page the agent ships, not a legal opinion.",
        ],
    ),
    Policy(
        id="compliance.business-details-present",
        family="compliance",
        summary="The footer or legal pages show the legal entity name, a registered or business address, and a support contact email.",
        applies_when="Web and frontend apps that collect personal data, take a payment, or send marketing.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Detect a public site, a signup, a checkout, or a marketing send.",
            "Show the legal entity name, a registered or business address, and a support contact email in the footer or on a legal page linked from the footer.",
            "A missing entity name, a placeholder address, or a support email that does not resolve fails the pre launch check.",
            "Record the footer or legal page that was checked. Do not invent an address or an entity name.",
        ],
        recommended=[
            "Keep the same entity name and address on the privacy policy, the terms, and marketing email.",
            "Related: compliance.marketing-unsubscribe requires a real postal address in marketing email. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A production footer with no legal entity name and no support email.",
            "A legal page that says TODO instead of a business address.",
            "A support contact that is only a chat widget with no email.",
        ],
        verification=[
            "A review that the footer or legal page shows the entity name, the address, and a working support email."
        ],
        evidence=["The page that was checked and the three details, with no customer data."],
        references=[
            "Company disclosure and ecommerce identity rules in several markets are a common reason for this control.",
        ],
    ),
    Policy(
        id="compliance.licensed-media",
        family="compliance",
        summary="Stock photos, illustrations, icons, fonts, and other media have a verified commercial licence and any required attribution.",
        applies_when="Web, frontend, and marketing work that ships photos, illustrations, icons, fonts, audio, or video.",
        application_types=["web", "frontend"],
        categories=["compliance"],
        mandatory=[
            "Inventory stock photos, illustrations, icons, fonts, and other media the product ships.",
            "Verify a commercial licence for each item, and include the attribution the licence requires.",
            "Do not ship media with an unknown source, a personal-use-only licence, or missing required attribution.",
            "Keep the licence record with the asset or in a media inventory the review can read.",
            "Record the inventory in review. Do not copy licence keys or account credentials into the note.",
        ],
        recommended=[
            "Prefer assets the team created or licensed for commercial use, and self-host fonts as compliance.self-hosted-fonts requires.",
            "Related: compliance.self-hosted-fonts keeps the font licence file with self hosted fonts. compliance.user-upload-copyright-agent covers user uploads. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A landing page photo downloaded from a search result with no licence record.",
            "An icon set used commercially under a personal-use licence.",
            "A font or illustration whose required attribution is missing from the product.",
        ],
        verification=[
            "A review that each shipped stock photo, illustration, icon, font, and media file has a commercial licence and any required attribution."
        ],
        evidence=["The media inventory and the licence or attribution record for each item."],
        references=[
            "Distinct from compliance.user-upload-copyright-agent, which covers content users upload.",
        ],
    ),
)
