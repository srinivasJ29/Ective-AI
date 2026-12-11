package com.ective.brain;

import com.ective.core.DetectionResult;
import com.ective.model.SecurityPolicy;
import com.ective.watch.RansomwareBehaviorDetector;

/**
 * Interface for Ective Brain's local threat reasoning and explanation stage.
 */
public interface LocalBrainAdvisor {
    BrainAssessment reason(
            DetectionResult detection,
            RansomwareBehaviorDetector.BurstAssessment burst,
            SecurityPolicy policy
    );
}
