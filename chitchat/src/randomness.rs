use rand::Rng;
#[cfg(feature = "seeded-gossip")]
use rand::rngs::SmallRng;

/// Random draws for equally eligible members of an outgoing message.
#[derive(Default)]
pub(crate) struct MessageRandomness {
    #[cfg(feature = "seeded-gossip")]
    seeded: Option<SmallRng>,
}

impl MessageRandomness {
    #[cfg(feature = "seeded-gossip")]
    pub(crate) fn seeded(rng: SmallRng) -> Self {
        Self { seeded: Some(rng) }
    }

    pub(crate) fn rng(&mut self) -> impl Rng + '_ {
        #[cfg(feature = "seeded-gossip")]
        {
            match &mut self.seeded {
                Some(rng) => MessageRng::Seeded(rng),
                None => MessageRng::Local(local_message_rng()),
            }
        }
        #[cfg(not(feature = "seeded-gossip"))]
        local_message_rng()
    }
}

#[cfg(not(test))]
type LocalMessageRng = rand::rngs::ThreadRng;

#[cfg(test)]
type LocalMessageRng = rand::rngs::StdRng;

#[cfg(not(test))]
fn local_message_rng() -> LocalMessageRng {
    rand::rng()
}

#[cfg(test)]
fn local_message_rng() -> LocalMessageRng {
    use rand::SeedableRng;
    LocalMessageRng::seed_from_u64(9)
}

#[cfg(feature = "seeded-gossip")]
enum MessageRng<'a> {
    Local(LocalMessageRng),
    Seeded(&'a mut SmallRng),
}

#[cfg(feature = "seeded-gossip")]
impl rand::TryRng for MessageRng<'_> {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        match self {
            Self::Local(rng) => rng.try_next_u32(),
            Self::Seeded(rng) => rng.try_next_u32(),
        }
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        match self {
            Self::Local(rng) => rng.try_next_u64(),
            Self::Seeded(rng) => rng.try_next_u64(),
        }
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        match self {
            Self::Local(rng) => rng.try_fill_bytes(bytes),
            Self::Seeded(rng) => rng.try_fill_bytes(bytes),
        }
    }
}
