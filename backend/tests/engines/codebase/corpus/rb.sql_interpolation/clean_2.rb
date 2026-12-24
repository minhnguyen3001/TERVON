# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def sorted(params)
    Post.order(created_at: :desc)
  end
end
