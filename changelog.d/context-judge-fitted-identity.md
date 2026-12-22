---
group: Changed
---
Context service: the judge's fitted threshold is used only when the model and quantisation it was fitted on (`context_judge_fitted_on`) match what is served (`context_judge_served`). Otherwise, also for an existing configuration that records neither, the judge is off (the index's own ranking) and the service says why and how to re-fit. **A site with the judge on must set both after re-fitting, or the judge goes off at the next deploy.** Rebuild the image before setting them: an older image refuses the new keys and does not start.
