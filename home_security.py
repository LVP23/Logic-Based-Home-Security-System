

rules = [
    ("R1", {"motion", "night"}, "activity_detected"),
    ("R2", {"activity_detected", "no_authorized_person"}, "suspicious"),
    ("R3", {"door_open", "armed"}, "suspicious"),
    ("R4", {"window_open", "armed"}, "suspicious"),
    ("R5", {"glass_break", "armed"}, "intrusion"),
    ("R6", {"suspicious", "armed"}, "intrusion"),
    ("R7", {"smoke", "high_temp"}, "fire"),
    ("R8", {"gas_leak", "high_temp"}, "emergency"),
    ("R9", {"fire"}, "emergency"),
    ("R10", {"intrusion"}, "alarm"),
    ("R11", {"emergency"}, "alarm"),
    ("R12", {"intrusion"}, "notification"),
    ("R13", {"emergency"}, "notification")
]


def forward_chaining(initial_facts):

    facts = set(initial_facts)
    inferred_sequence = []
    
    print("\nInitial Facts:", sorted(facts))
    print("\n--- Forward Chaining Process ---")

    changed = True

    while changed:
        changed = False

        for rule_name, conditions, conclusion in rules:

            if conditions.issubset(facts) and conclusion not in facts:

                facts.add(conclusion)
                inferred_sequence.append(conclusion)

                print(f"{rule_name}: {conclusion} inferred")

                changed = True

    print("\n--- Inference Results ---")

    if inferred_sequence:
        print("Inferred Facts:", inferred_sequence)
    else:
        print("No new facts inferred.")


    print("\n--- FINAL SECURITY DECISION ---")

    if "alarm" in facts:
        print("ALARM TRIGGERED!")

    else:
        print("No alarm required.")

    if "notification" in facts:
        print("Security Notification Sent.")

    if "intrusion" in facts:
        print("WARNING: Intrusion Detected!")

    if "fire" in facts:
        print("WARNING: Fire Detected!")

    if "emergency" in facts:
        print("WARNING: Emergency Detected!")

    if "activity_detected" in facts and "suspicious" not in facts:
        print("Harmless or authorized activity detected.")

    print("\nAll Final Facts:", sorted(facts))

    return facts



scenarios = {

    "SCENARIO 1: ALL CLEAR": {
        "armed"
    },

    "SCENARIO 2: INTRUSION ATTEMPT": {
        "motion",
        "night",
        "no_authorized_person",
        "armed",
        "door_open"
    },

    "SCENARIO 3: FIRE DETECTION": {
        "smoke",
        "high_temp"
    },

    "SCENARIO 4: FALSE POSITIVE": {
        "motion",
        "night",
        "authorized_person"
    }
}



for scenario_name, initial_facts in scenarios.items():

    print("\n" + "=" * 55)
    print(scenario_name)
    print("=" * 55)

    forward_chaining(initial_facts)
