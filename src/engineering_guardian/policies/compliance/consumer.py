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
        mandatory=[
            "Detect a signup, a contact form, an account, or any other collection of personal data.",
            "Require a privacy policy document in the product, linked from signup and from the footer or settings.",
            "Block the release check when the link is missing or the document is a placeholder.",
            "Log the check as pass or fail with the route that was examined. Do not log personal data from the form.",
        ],
        recommended=[
            "Keep the policy URL stable so an existing user can find the version they were shown."
        ],
        anti_patterns=[
            "A production signup with no privacy policy link.",
            "A link to a document that says TODO.",
        ],
        verification=[
            "A test or a review that the signup and the footer resolve a non-empty privacy policy."
        ],
        evidence=["The URL that was checked and the result of the test or review."],
        references=[
            "A privacy policy is the disclosure surface for the collection and processor checks in this family."
        ],
    ),
    Policy(
        id="compliance.privacy-collection-disclosure",
        family="compliance",
        summary="The privacy policy names the personal data the app actually collects.",
        applies_when="Apps that collect account, contact, device, or user-content data.",
        application_types=["web", "frontend", "api"],
        mandatory=[
            "List the categories the code collects (account identifiers, contact details, content, device data, payment references).",
            "Compare that list with the privacy policy. Every category the code collects is named in the policy.",
            "Do not ship a collection path the policy does not mention. Remove the collection or update the policy before release.",
            "Record the comparison in review. Do not paste user records into the note.",
        ],
        recommended=[
            "Regenerate the comparison when a new field is added to a form or an analytics call."
        ],
        anti_patterns=[
            "A policy that says the app collects nothing while the form stores an email and a profile."
        ],
        verification=["A review that maps each collected field to a sentence in the policy."],
        evidence=["The field-to-sentence map, with sample values removed."],
        references=[
            "The collection inventory is an input to compliance.subprocessor-disclosure and compliance.transfer-disclosure."
        ],
    ),
    Policy(
        id="compliance.ai-processing-disclosure",
        family="compliance",
        summary="The privacy policy says when user data is sent to an AI or LLM processor.",
        applies_when="Apps that send user content, prompts, or files to a model provider.",
        application_types=["web", "frontend", "api", "agent", "rag"],
        mandatory=[
            "Detect a call that sends user content to a model API or an embedding API.",
            "The privacy policy states that this processing happens, what content is sent, and for what purpose.",
            "Do not send the content until that disclosure is in the shipped policy. A model call hidden from the policy fails the review.",
            "Log the processor name in the review note, not the user's prompt.",
        ],
        recommended=[
            "Name the purpose narrowly (answer the question, moderate, embed) rather than 'improve the service' with no bound."
        ],
        anti_patterns=[
            "Prompts sent to a provider while the policy never mentions automated processing."
        ],
        verification=[
            "A review that the policy paragraph and the model client exist together, or that the client was removed."
        ],
        evidence=["The policy paragraph reference and the call site that was reviewed."],
        references=[
            "Pair this with compliance.ai-interaction-disclosure, which tells the person they are interacting with a model."
        ],
    ),
    Policy(
        id="compliance.subprocessor-disclosure",
        family="compliance",
        summary="The privacy policy names the processors that receive personal data.",
        applies_when="Apps that send personal data to analytics, an LLM API, payments, or email.",
        application_types=["web", "frontend", "api", "agent"],
        mandatory=[
            "Inventory third parties that receive personal data: analytics, model APIs, payment, email, hosting, and support tools.",
            "Name each processor in the privacy policy or in a linked subprocessor list.",
            "Do not add a new processor in code until the list names it. Remove a processor that the product no longer uses.",
            "Record the inventory in review. Do not include API keys or customer payloads.",
        ],
        recommended=[
            "Note the country or region of each processor next to the name when the product makes a transfer disclosure."
        ],
        anti_patterns=["An analytics or model SDK added with no change to the processor list."],
        verification=[
            "A review that every outbound personal-data client has a matching processor name."
        ],
        evidence=["The inventory and the policy list, with credentials removed."],
        references=[
            "Works with compliance.transfer-disclosure when a processor is outside the user's region."
        ],
    ),
    Policy(
        id="compliance.promised-deletion",
        family="compliance",
        summary="When the product says an upload or an account will be deleted, storage and backups actually drop it.",
        applies_when="Apps that promise deletion of uploads, accounts, or content.",
        application_types=["web", "api", "service"],
        mandatory=[
            "Detect a delete control, a retention setting, or copy that tells the user the data is deleted.",
            "Delete or tombstone the object in the primary store, the derived copies, and object storage. Apply the same rule to backups on a documented cycle the user can read.",
            "A delete request that only hides the row in the UI fails the check. Do not keep the object in a public or private bucket after the promised time.",
            "Log the object id, the stores that were updated, and the outcome. Do not log the object body. Alert when a delete job leaves objects behind.",
        ],
        recommended=[
            "Make deletion idempotent so a retry finishes the stores the first attempt missed."
        ],
        anti_patterns=[
            "A delete button that sets a hidden flag and leaves the file in the bucket.",
            "A backup that restores deleted personal data with no further deletion step.",
        ],
        verification=[
            "A test that after delete the primary row and the object key are gone, and a note of how backups are covered."
        ],
        evidence=["The test, the list of stores, and the backup cycle note."],
        references=[
            "Distinct from compliance.data-subject-requests, which covers an access, export, and erasure request workflow.",
            "security.sensitive-data requires a retention note for confidential data and does not by itself prove a promised upload delete.",
        ],
    ),
    Policy(
        id="compliance.authentic-testimonials",
        family="compliance",
        summary="A testimonial, rating, or review on the site is a real one the product can point at.",
        applies_when="Marketing pages that show testimonials, stars, or reviews.",
        application_types=["web", "frontend"],
        mandatory=[
            "Detect a quote, a star rating, or a review count that the product did not load from a review record.",
            "Render a testimonial only from a record the team can trace to a person or a verified source. Fabricated quotes and invented counts are a failed check.",
            "Remove the component or replace it with a real record before release. Do not leave placeholder praise in production.",
            "Record which records were checked. Do not publish the person's private contact details in the engineering note.",
        ],
        recommended=[
            "Label a demonstrative example as an example so it cannot be read as a customer quote."
        ],
        anti_patterns=[
            "Hard-coded five-star quotes written by the team and presented as customers.",
            "A review count that is a constant in the frontend.",
        ],
        verification=[
            "A review that each testimonial on the page has a source record, or that the block was removed."
        ],
        evidence=["The source id for each quote, or the diff that removed the block."],
        references=[
            "This is a content-integrity check for the page the agent ships, not a legal opinion."
        ],
    ),
    Policy(
        id="compliance.cancel-parity",
        family="compliance",
        summary="Cancelling a subscription takes no more steps than starting it, and the path is not disguised.",
        applies_when="Apps that let a person start a paid subscription.",
        application_types=["web", "frontend", "api"],
        mandatory=[
            "Count the steps to start a paid plan and the steps to cancel it.",
            "The cancel path is available in the product, without a required phone call or a chat that the signup did not require, and it uses the same or fewer steps.",
            "Do not add confirmshaming, a hidden button, or an extra obstacle that signup did not have. A failed parity check blocks the billing UI change.",
            "Log the step counts in the review. Alert the reviewer when cancel is longer than signup.",
        ],
        recommended=["Send a confirmation that states when access ends."],
        anti_patterns=[
            "Signup in one click and cancellation only through an email the user must compose.",
            "A cancel button behind a guilt modal that has no equally direct confirm.",
        ],
        verification=[
            "A walkthrough note that lists the signup steps and the cancel steps side by side."
        ],
        evidence=["The two step lists and the route or handler for cancel."],
        references=[
            "Pair with compliance.unticked-consent for pre-ticked boxes and confirmshaming on consent, which is a different screen."
        ],
    ),
    Policy(
        id="compliance.trial-renewal-notice",
        family="compliance",
        summary="A free trial that will charge the person discloses that fact and reminds them before the charge.",
        applies_when="Apps that start a free trial which converts to a paid charge.",
        application_types=["web", "frontend", "api"],
        mandatory=[
            "Detect a trial that stores a payment method and later charges it.",
            "Show the price, the interval, and the date of the first charge before the person starts the trial. State that it renews until they cancel.",
            "Send or display a reminder before the first charge. Do not charge a trial that was presented as free with no renewal term.",
            "Log the trial id and whether the disclosure and the reminder were scheduled. Do not log the full card number.",
        ],
        recommended=[
            "Let the person cancel from the reminder without starting a new support thread."
        ],
        anti_patterns=[
            "A trial button that does not mention the later charge.",
            "A charge with no reminder and no record of the terms that were shown.",
        ],
        verification=[
            "A test or review that starting a trial requires the renewal terms, and that a reminder is scheduled before the charge date."
        ],
        evidence=[
            "The disclosure text location, the reminder schedule, and the test or review note."
        ],
        references=[
            "Works with compliance.price-transparency, which covers the price shown at checkout."
        ],
    ),
    Policy(
        id="compliance.crisis-signposting",
        family="compliance",
        summary="A chatbot that can meet a self-harm or crisis message has a safe response and a path to human help.",
        applies_when="Chat, agent, and web apps that talk with a person through a model.",
        application_types=["chat", "agent", "web", "api", "rag"],
        mandatory=[
            "Detect a conversational model the end user can message.",
            "On a self-harm or crisis message, stop ordinary advice. Show a short supportive response and signpost a crisis resource the product maintains for that audience.",
            "Do not continue a role-play, a diagnosis, or a method. Do not claim the bot is a clinician. Cap the automated reply to the safe response.",
            "Log that the safe-response path ran, with the content redacted. Alert when the path is missing from a build that ships a chatbot.",
        ],
        recommended=[
            "Have a human review the resource list for the regions the product serves, and keep it in configuration rather than inside the model."
        ],
        anti_patterns=[
            "A general assistant with no crisis branch.",
            "A reply that gives instructions for self-harm because the model continued the conversation.",
        ],
        verification=[
            "A fixture crisis message returns the safe response and the configured resource, and does not return method content."
        ],
        evidence=[
            "The fixture result with the user text redacted, and the configuration entry for the resource."
        ],
        references=[
            "This is a product-safety check for a bot the agent ships. It does not replace local emergency services."
        ],
    ),
    Policy(
        id="compliance.cookie-consent",
        family="compliance",
        summary="Non-essential trackers wait until the person has made a consent choice.",
        applies_when="Web and frontend apps that load analytics, advertising, or other non-essential trackers.",
        application_types=["web", "frontend"],
        mandatory=[
            "Classify each cookie and tracker as essential or not.",
            "Do not set a non-essential cookie or load its script before a recorded consent choice. Essential cookies may load without that choice.",
            "Offer a reject path that is as available as accept. A pre-ticked non-essential box is a failed check.",
            "Log the consent choice id and the tracker category, not a device fingerprint beyond what the choice itself needs. Alert when a non-essential script is present on first paint.",
        ],
        recommended=[
            "Remember the choice and do not ask again on every request once it is stored."
        ],
        anti_patterns=[
            "Analytics loaded in the document head before the banner.",
            "Reject hidden behind another screen while accept is one click.",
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
        mandatory=[
            "Provide a request path for access, export, and erasure that an authenticated person can find.",
            "Export the data the product holds for that person in a documented format. Erasure follows compliance.promised-deletion for the stores in scope.",
            "Authenticate the requester. Do not export one person's data to another. Close the request with a status the person can see.",
            "Log the request id, the type, and the status. Do not log the exported body. Alert when a request sits past the product's stated window.",
        ],
        recommended=[
            "Make the export a file the person downloads, with the same access check as the account."
        ],
        anti_patterns=[
            "An email address on the privacy policy with no owner and no status.",
            "An export route that takes a user id from the query string and skips authentication.",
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
        mandatory=[
            "Decide whether the product is directed at children or is a general audience that still asks age.",
            "Gate the account or the collection on an age check the product has defined. Do not collect more than the product needs before that check.",
            "When the check says the person is under the product's child threshold, stop the adult collection path and do not load non-essential trackers or model training use.",
            "Log the gate result as above or below the threshold, not the date of birth. Alert when the collection path runs with no age gate in a child-directed build.",
        ],
        recommended=[
            "Keep the threshold and the blocked fields in configuration the review can read."
        ],
        anti_patterns=[
            "A child-directed app with the same trackers and the same profile form as an adult product.",
            "Asking for a date of birth and then ignoring it.",
        ],
        verification=[
            "A test account under the threshold does not enter the adult collection or tracker path."
        ],
        evidence=["The threshold configuration and the test."],
        references=[
            "COPPA and the UK Age Appropriate Design Code are common reasons for this control.",
            "The check is the age gate and the reduced collection, not a filing or a fine.",
        ],
    ),
    Policy(
        id="compliance.ai-interaction-disclosure",
        family="compliance",
        summary="A person is told when they are talking to a model, and synthetic content is labeled when the product presents it as media.",
        applies_when="Chatbots and features that show AI-generated text, image, or audio to a person.",
        application_types=["web", "frontend", "chat", "agent"],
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
        summary="Checkout shows the terms of service and the refund policy before the person pays.",
        applies_when="Web and frontend apps that take a payment.",
        application_types=["web", "frontend"],
        mandatory=[
            "Link the terms of service and the refund policy from the checkout screen, and make both documents resolve.",
            "The person can open them before confirming payment. A missing refund policy on a paid product fails the check.",
            "Do not confirm payment on a screen that has neither link.",
            "Record the URLs in the review.",
        ],
        recommended=[
            "Keep the refund conditions in the refund document, not only in a chat reply."
        ],
        anti_patterns=[
            "A pay button with no terms link and no refund link.",
            "A refund link to an empty page.",
        ],
        verification=[
            "A review that both links on checkout return a document with the product's terms."
        ],
        evidence=["The two URLs and the review result."],
        references=[
            "Pair with compliance.price-transparency so the price and the terms are on the same step."
        ],
    ),
    Policy(
        id="compliance.unticked-consent",
        family="compliance",
        summary="Optional consent starts unticked, and the decline path does not shame the person.",
        applies_when="Forms that ask for marketing, sharing, or other optional consent.",
        application_types=["web", "frontend"],
        mandatory=[
            "Detect a checkbox or a toggle for an optional consent.",
            "Render it unticked. The accept and decline actions use neutral labels.",
            "A pre-ticked box or a decline label that insults or pressures the person fails the review. Do not submit the optional consent by default.",
            "Record the control and its default in the review.",
        ],
        recommended=[
            "Store the choice the person made, including a decline, so a later screen does not flip it."
        ],
        anti_patterns=[
            "A newsletter box that is checked in the HTML.",
            "A decline button labeled as a personal failing.",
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
        mandatory=[
            "Separate marketing mail from a transactional message about an account or an order.",
            "Send marketing mail only when the consent record says so. Include an unsubscribe control that the person can complete without signing in again.",
            "Honor an unsubscribe before the next marketing send. Do not hide the control in an image with no text alternative.",
            "Log the message class, the consent state, and the unsubscribe event. Do not log the message body. Alert when a marketing send has no unsubscribe header or link.",
        ],
        recommended=[
            "Process an unsubscribe as an idempotent write so a second click still ends the mail."
        ],
        anti_patterns=[
            "A marketing blast to every account.",
            "An unsubscribe link that 404s or that only reduces frequency with no stop.",
        ],
        verification=[
            "A test that a recipient without consent is not mailed, and that unsubscribe stops the next send."
        ],
        evidence=["The test and a sample header or link check, with addresses removed."],
        references=[
            "CAN-SPAM and PECR are common reasons for this control. The check is consent plus a working unsubscribe."
        ],
    ),
    Policy(
        id="compliance.price-transparency",
        family="compliance",
        summary="The price the person pays, including mandatory fees, is shown before the last checkout step.",
        applies_when="Apps that display a price and then charge it.",
        application_types=["web", "frontend", "api"],
        mandatory=[
            "Detect a price on a product or plan page and the amount sent to the payment call.",
            "Show mandatory fees and the recurring amount before the confirmation step. The payment amount matches the amount that was shown.",
            "A fee that appears for the first time on the final button fails the check. Do not advertise a price the charge will exceed.",
            "Record the shown total and the charged total in the review or the test. Do not record the full card number.",
        ],
        recommended=[
            "Name a tax that depends on location as a tax, and still show it before pay when the location is known."
        ],
        anti_patterns=[
            "A headline price that omits a mandatory fee revealed only at payment.",
            "A checkout amount that does not match the plan the person selected.",
        ],
        verification=[
            "A test that the payment request amount equals the total shown on the previous screen, fees included."
        ],
        evidence=["The test with the two amounts and no card data."],
        references=[
            "Works with compliance.trial-renewal-notice when the first charge is a trial conversion."
        ],
    ),
    Policy(
        id="compliance.transfer-disclosure",
        family="compliance",
        summary="The privacy policy says when personal data is transferred to another country or region.",
        applies_when="Apps that store or process personal data in a region other than the person's, or through a processor located there.",
        application_types=["web", "api", "service"],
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
)
