module.exports = function(eleventyConfig) {
  eleventyConfig.addPassthroughCopy({
    "src/css": "css",
    "src/img": "img",
    "src/js": "js",
    "src/certs": "certs"
  });

  eleventyConfig.addFilter("tanggalIndo", function(date) {
    return new Date(date).toLocaleDateString('id-ID', {
      day: 'numeric', month: 'short', year: 'numeric'
    });
  });

  eleventyConfig.addFilter("isoDate", function(date) {
    return new Date(date).toISOString().slice(0, 10);
  });

  // Explicit collection: newest post first, always.
  eleventyConfig.addCollection("writeups", function(collectionApi) {
    return collectionApi.getFilteredByTag("writeups").sort((a, b) => b.date - a.date);
  });

  // No more .reverse() needed anywhere — the collection is already newest-first.
  eleventyConfig.addFilter("recent", function(posts, limit = 4) {
    const max = Math.max(0, Math.floor(Number(limit) || 4));

    return [...(posts || [])]
        .sort((a, b) => b.date - a.date)
        .slice(0, max);
});

  eleventyConfig.addFilter("related", function(posts, category, currentUrl, limit = 3) {
    return [...(posts || [])]
      .filter(p => p.data.category === category && p.url !== currentUrl)
      .slice(0, limit);
  });

  return {
    dir: { input: "src", output: "_site" }
  }
};
