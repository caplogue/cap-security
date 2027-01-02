package com.caplogue.capsecurity;

/**
 * #5707 (MASA AL2 1.5.1.4: "Pending Intents are immutable, and the app explicitly specifies the exact package,
 * action, and component"). The autofill picker's PendingIntent has to stay mutable (the system adds the form's
 * structure to it when it starts the picker), so CapAutofillService names all three: this package, this action and
 * AutofillPickActivity. The picker opens only for that action and this package; anything else closes it with
 * nothing filled. No Android classes here: test/PickIntentTest.java runs it on a plain JDK.
 */
public final class PickIntent {
    public static final String ACTION = "com.caplogue.capsecurity.action.AUTOFILL_PICK";

    private PickIntent() {}

    /** Whether the picker was started by our own autofill service's intent (action and package both ours). */
    public static boolean accepted(String action, String intentPackage, String ownPackage) {
        return ACTION.equals(action) && ownPackage != null && !ownPackage.isEmpty() && ownPackage.equals(intentPackage);
    }
}
