DRAFT_NOTE = (
    "Changes are saved to the service's pending DRAFT and are NOT live until deploy_draft is called. "
    "If a draft already exists it is updated; otherwise one is created from the current config."
)

REFERENCE_NOTE = (
    "Every draft save is validated as a whole, so references must be valid at each step: "
    "create the things being referenced first, and remove references before deleting what they point to."
)
